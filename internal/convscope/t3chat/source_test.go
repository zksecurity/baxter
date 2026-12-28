package t3chat

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/testfixture/sockettest"
)

func TestSourceRequiresACompleteBoundConversation(t *testing.T) {
	const principal = "sha256:0123"
	const turn = `{"type":"user_message","createdBy":"user","creationSource":"web","text":"read the logs","updatedAt":"2026-01-02T03:04:05Z"}`
	const valid = `{"principalId":"sha256:0123","hasMore":false,"items":[` + turn + `]}`
	for _, tc := range []struct {
		name, reply string
		ok          bool
	}{
		{"valid", valid, true},
		{"other principal", strings.Replace(valid, principal, "another", 1), false},
		{"paged", strings.Replace(valid, "false", "true", 1), false},
		{"unknown completeness", strings.Replace(valid, `"hasMore":false,`, "", 1), false},
		{"missing items", strings.Replace(valid, `[`+turn+`]`, "null", 1), false},
		{"truncated message", strings.Replace(valid, `"text":`, `"textTruncated":true,"text":`, 1), false},
		{"missing time", strings.Replace(valid, `,"updatedAt":"2026-01-02T03:04:05Z"`, "", 1), false},
		{"reordered", strings.Replace(valid, turn, turn+","+strings.Replace(turn, "2026", "2025", 1), 1), false},
		{"redirect", "", false},
		{"partial", valid[:len(valid)-1], false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, err := os.MkdirTemp(sockettest.Use(t), "t3-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.RemoveAll(dir) })
			socket := filepath.Join(dir, "t3.sock")
			ln, err := net.Listen("unix", socket)
			if err != nil {
				t.Fatal(err)
			}
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/conversation" || r.URL.Query().Get("principalId") != principal {
					t.Error("wrong request")
				}
				if tc.reply == "" {
					http.Redirect(w, r, "/other", http.StatusTemporaryRedirect)
					return
				}
				_, _ = io.WriteString(w, tc.reply)
			}))
			srv.Listener.Close()
			srv.Listener = ln
			srv.Start()
			defer srv.Close()
			s := Source{Socket: socket, PrincipalID: principal}
			turns, err := s.Turns(t.Context())
			if (err == nil) != tc.ok || tc.ok && (len(turns) != 1 || turns[0].Text != "read the logs") {
				t.Fatalf("got %d turns, error %v", len(turns), err)
			}
			cancelled, stop := context.WithCancel(t.Context())
			stop()
			if _, err = s.Turns(cancelled); err == nil {
				t.Error("ignored cancellation")
			}
		})
	}
}
