package t3chat

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/convscope"
)

// Activity positions include tools and can have arbitrarily large gaps.
type cursorFixture struct {
	items    []threadItem
	calls    []int
	pageSize int
	fail     bool
	threadID string
}

func newCursorFixture(n int) *cursorFixture {
	f := &cursorFixture{threadID: "alpha", pageSize: 38}
	for i := range n {
		pos, body := i*4, strings.Repeat("x", 335)+fmt.Sprint(i)
		meta := itemMetadata{ID: fmt.Sprintf("item%d", i), Type: "assistant_message", CreatedBy: "agent", Source: "provider", UpdatedAt: time.Unix(int64(i)+1, 0).UTC()}
		if i%4 == 0 {
			meta.Type, meta.CreatedBy, meta.Source = "user_message", "user", "web"
		}
		f.items = append(f.items, threadItem{itemMetadata: meta, Position: &pos, Text: &body})
	}
	return f
}

func (f *cursorFixture) page(_ context.Context, args map[string]any) (threadPage, error) {
	var p threadPage
	p.Thread.ID = f.threadID
	p.Thread.UpdatedAt = time.Unix(100000, 0).UTC()
	if f.fail {
		return p, errors.New("source offline")
	}
	after, ok := args["afterPosition"].(int)
	if !ok {
		after = -2
	}
	f.calls = append(f.calls, after)
	i := len(f.items) - 1
	if ok {
		i = slices.IndexFunc(f.items, func(it threadItem) bool { return *it.Position > after })
	}
	if i < 0 {
		i = len(f.items)
	}
	end := min(i+f.pageSize, len(f.items))
	more := end < len(f.items)
	p.HasMore = &more
	p.Items = append([]threadItem{}, f.items[i:end]...)
	if end > i {
		p.NextPosition = f.items[end-1].Position
	}
	return p, nil
}

func TestCursorReadsOnlyOverlapAndNewMessages(t *testing.T) {
	f := newCursorFixture(2155)
	var c Cursor
	one, err := readThread(t.Context(), "alpha", f.page, &c, nil)
	if err != nil || len(one) != 2155 || len(f.calls) != 58 {
		t.Fatalf("first read: turns %d calls %d %v", len(one), len(f.calls), err)
	}
	encoded, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var restored Cursor
	if err := json.Unmarshal(encoded, &restored); err != nil {
		t.Fatal(err)
	}
	f.calls = nil
	same, err := readThread(t.Context(), "alpha", f.page, &restored, nil)
	if err != nil || !reflect.DeepEqual(one, same) || !slices.Equal(f.calls, []int{(2155 - overlap - 1) * 4}) {
		t.Fatalf("resume: %d turns, calls %v, %v", len(same), f.calls, err)
	}
	f = newCursorFixture(2157)
	updated, err := readThread(t.Context(), "alpha", f.page, &restored, nil)
	if err != nil || len(updated) != 2157 || len(f.calls) != 1 || updated[2156].Author != convscope.Parent || !slices.Equal(updated[:2155], one) {
		t.Fatalf("append: %d turns, calls %v, %v", len(updated), f.calls, err)
	}
	// A paginated tail still gets the consistency check.
	f = newCursorFixture(2202)
	if turns, err := readThread(t.Context(), "alpha", f.page, &restored, nil); err != nil || len(turns) != 2202 || len(f.calls) != 3 || f.calls[2] != -2 {
		t.Fatalf("long append: %d turns, calls %v, %v", len(turns), f.calls, err)
	}
}

func TestCursorRefreshesStreamingReplyWithoutFullRead(t *testing.T) {
	f := newCursorFixture(2148)
	var c Cursor
	if _, err := readThread(t.Context(), "alpha", f.page, &c, nil); err != nil {
		t.Fatal(err)
	}
	f.calls = nil
	last := &f.items[len(f.items)-1]
	*last.Text = "completed reply"
	last.UpdatedAt = last.UpdatedAt.Add(time.Millisecond)
	got, err := readThread(t.Context(), "alpha", f.page, &c, func(reason string) { t.Errorf("unexpected rewind: %s", reason) })
	if err != nil || len(f.calls) != 1 || got[len(got)-1].Text != *last.Text {
		t.Fatalf("streaming update: %v, %v", f.calls, err)
	}
	// A user edit must replace the old instruction even without a full refresh.
	f.calls = nil
	*f.items[len(f.items)-4].Text = "withdraw access"
	var reason string
	got, err = readThread(t.Context(), "alpha", f.page, &c, func(why string) { reason = why })
	if err != nil || len(f.calls) != 1 || reason != "" || got[len(got)-4].Text != "withdraw access" {
		t.Fatalf("user edit: %v, %s, %v", f.calls, reason, err)
	}
}

func TestCursorDoesNotTrustFailedOrChangedReads(t *testing.T) {
	base := newCursorFixture(46)
	var cursor Cursor
	if _, err := readThread(t.Context(), "alpha", base.page, &cursor, nil); err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"edited", "source", "moved", "rewind", "offline", "wrong thread", "other enrollment", "partial"} {
		t.Run(scenario, func(t *testing.T) {
			f := newCursorFixture(46)
			c, id := cursor, "alpha"
			wantErr := false
			switch scenario {
			case "edited":
				*f.items[44].Text = "withdraw access"
			case "source":
				f.items[44].Source = "mcp"
			case "moved":
				*f.items[44].Position++
			case "rewind":
				f.items = f.items[:27]
			case "offline":
				f.fail, wantErr = true, true
			case "wrong thread":
				f.threadID, wantErr = "other", true
			case "other enrollment":
				f.threadID, id = "other", "other"
			case "partial":
				f.items[45].Text = nil
				wantErr = true
			}
			var reason string
			got, err := readThread(t.Context(), id, f.page, &c, func(why string) { reason = why })
			if scenario == "moved" && reason != "position_changed" || scenario == "rewind" && reason != "message_missing" {
				t.Fatalf("unexpected refresh cause: %q", reason)
			}
			if wantErr {
				if err == nil || got != nil || !reflect.DeepEqual(c, cursor) {
					t.Fatal("failed read reused or modified a checkpoint")
				}
				return
			}
			wantFull := scenario == "rewind" || scenario == "other enrollment" || scenario == "moved"
			if err != nil || slices.Contains(f.calls, -1) != wantFull {
				t.Fatalf("unexpected refresh: %v %v", f.calls, err)
			}
			full, err := readThread(t.Context(), id, f.page, nil, nil)
			if err != nil || !slices.Equal(got, full) {
				t.Fatal("refresh disagreed with full read")
			}
		})
	}
}

func TestCursorRefreshesLegacyAuthorsOnce(t *testing.T) {
	f := newCursorFixture(overlap + 2)
	f.items[0].SourceThread = "alpha"
	f.items[1].SourceThread = "other"
	var c Cursor
	if _, err := readThread(t.Context(), "alpha", f.page, &c, nil); err != nil {
		t.Fatal(err)
	}
	// Only the old prefix was misclassified. An unchanged overlap cannot detect this.
	c.Format = 0
	c.Items[0].Message.CreatedBy = "system"
	f.calls = nil
	got, err := readThread(t.Context(), "alpha", f.page, &c, nil)
	if err != nil || len(got) != len(f.items) || got[0].Author != convscope.Parent || got[1].Author != convscope.Other || !slices.Equal(f.calls, []int{-1}) {
		t.Fatalf("expected one full refresh, got %v, %v", f.calls, err)
	}
	f.calls = nil
	again, err := readThread(t.Context(), "alpha", f.page, &c, nil)
	if err != nil || !slices.Equal(got, again) || !slices.Equal(f.calls, []int{4}) {
		t.Fatalf("expected only the overlap after refresh, got %v, %v", f.calls, err)
	}
}

func BenchmarkCursorCheck(b *testing.B) {
	f := newCursorFixture(2155)
	var c Cursor
	if _, err := readThread(b.Context(), "alpha", f.page, &c, nil); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for b.Loop() {
		f.calls = f.calls[:0]
		if _, err := readThread(b.Context(), "alpha", f.page, &c, nil); err != nil || len(f.calls) != 1 {
			b.Fatal(err)
		}
	}
	b.ReportMetric(float64(len(f.calls)), "pages/op")
}
