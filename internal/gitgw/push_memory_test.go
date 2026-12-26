package gitgw

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/auditlog"
	"github.com/zksecurity/baxter/internal/sshgw"
)

func TestPushMemory(t *testing.T) {
	var m pushMemory
	reserve := func(session string, size int, want bool) *pushReservation {
		t.Helper()
		r := m.forSession(session)
		if err := r.reserve(size); (err == nil) != want || err != nil && !errors.Is(err, ErrPushMemoryBusy) {
			t.Fatalf("reserve %d for %s: %v", size, session, err)
		}
		return r
	}
	var all []*pushReservation
	for i := range maxPushMemoryBytes / maxSessionPushMemoryBytes {
		session := fmt.Sprint("s", i)
		all = append(all, reserve(session, maxSessionPushMemoryBytes/2, true), reserve(session, maxSessionPushMemoryBytes/2, true))
		reserve(session, smallPushCommandBytes+1, false)
	}
	reserve("other", smallPushCommandBytes+1, false)
	reserve("other", smallPushCommandBytes, true)
	all[0].release()
	r := reserve("other", 1<<20, true)
	if err := r.reserve(2 << 20); err != nil || r.held != 2<<20 {
		t.Fatalf("grow: %v, %d", err, r.held)
	}
	r.release()
	r.release()
	for _, r := range all {
		r.release()
	}
	if m.total != 0 || len(m.sessions) != 0 {
		t.Fatalf("left over: %d, %v", m.total, m.sessions)
	}
}

// blockingReader blocks after its data until it is closed.
type blockingReader struct {
	data   *bytes.Reader
	closed chan struct{}
}

func (r *blockingReader) Read(p []byte) (int, error) {
	if r.data.Len() > 0 {
		return r.data.Read(p)
	}
	<-r.closed
	return 0, io.EOF
}

func (r *blockingReader) Close() error {
	close(r.closed)
	return nil
}

func TestUnfinishedPush(t *testing.T) {
	e := newConcEnv(t, "alice")
	c1 := e.commit(e.mainOID, "unfinished")
	line := testPktLine(fmt.Sprintf("%s %s %s\x00report-status\n", zeroOID, c1, concRef("alice", "unfinished")))
	push := func(stdin io.Reader, transport io.Closer) *countingPushChannel {
		ch := &countingPushChannel{stdin: stdin, exit: -1}
		e.h.HandleExec(t.Context(), sshgw.GitExecRequest{
			SessionID: "alice",
			Command:   "git-receive-pack '" + concOwner + "/" + concRepo + ".git'",
			Channel:   ch,
			Transport: transport,
		})
		return ch
	}

	e.h.pushCommandTimeout = 50 * time.Millisecond
	in := &blockingReader{data: bytes.NewReader([]byte(line)), closed: make(chan struct{})}
	push(in, in)
	if rec := lastPushLog(t, e.logBuf.String()); rec.Result != "rejected" || rec.Reason != auditlog.DenialPushCommandListTimeout.String() {
		t.Fatalf("timeout: %+v", rec)
	}

	e.h.pushCommandTimeout = time.Minute
	held := e.h.pushMemory.forSession("alice")
	if err := held.reserve(maxSessionPushMemoryBytes); err != nil {
		t.Fatal(err)
	}
	big := strings.Replace(line, "report-status", "report-status push-options", 1)
	big = testPktLine(big[4:]) + "0000" + strings.Repeat(testPktLine(strings.Repeat("x", 60000)), 2) + "0000"
	ch := push(strings.NewReader(big), nil)
	if rec := lastPushLog(t, e.logBuf.String()); rec.Reason != auditlog.DenialLimitReached.String() || !strings.Contains(ch.stderr.String(), "try again later") {
		t.Fatalf("busy: %+v, %q", rec, ch.stderr.String())
	}
	held.release()
	if e.h.pushMemory.total != 0 {
		t.Fatalf("%d bytes still reserved", e.h.pushMemory.total)
	}
}

// A list that is small never counts as a large one, whatever its buffer grows by.
func TestSmallListReservesNothing(t *testing.T) {
	list := ""
	for i := 0; ; i++ {
		line := testPktLine(fmt.Sprintf("%s %040d refs/heads/b%d\n", zeroOID, i+1, i))
		if len(list)+len(line)+4 > smallPushCommandBytes {
			break
		}
		list += line
	}
	list += "0000"
	largest := 0
	if _, err := parsePushCommandsWithLimit(strings.NewReader(list), maxPushCommandBytes, func(size int) error { largest = max(largest, size); return nil }); err != nil {
		t.Fatal(err)
	}
	if largest > smallPushCommandBytes {
		t.Errorf("a list of %d bytes reserved %d", len(list), largest)
	}
}
