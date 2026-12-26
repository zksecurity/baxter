package hcloudproxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/credservice"
)

// countingReader counts what a handler reads of a body.
type countingReader struct {
	io.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.Reader.Read(p)
	c.n += n
	return n, err
}

// An agent cannot fill the memory with bodies, neither where there should be none nor with
// many that it does not finish.
func TestBodyMemory(t *testing.T) {
	h := newTestHarness(t)
	token, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:write", Target: "staging"})
	send := func(method string, body io.Reader) int {
		r := httptest.NewRequest(method, "https://baxter.invalid/hcloud/staging/v1/servers", body)
		r.Header.Set("Authorization", "Bearer "+token)
		return h.serve(r).code
	}
	large := &countingReader{Reader: strings.NewReader(strings.Repeat("x", 1<<20))}
	if code := send("GET", large); code != http.StatusBadRequest || large.n > 64<<10 {
		t.Errorf("GET with a body: HTTP %d after %d bytes", code, large.n)
	}

	h.proxy.bodies.PerAgent = 28 << 10 // 8 + 16 KiB while the buffer grows
	done := make(chan int)
	pr, pw := io.Pipe()
	go func() { done <- send("POST", pr) }()
	_, _ = pw.Write([]byte(strings.Repeat(" ", 10<<10))) // Baxter has 16 KiB for it
	if code := send("POST", strings.NewReader(strings.Repeat(" ", 10<<10))); code != http.StatusServiceUnavailable {
		t.Errorf("a second large body: HTTP %d", code)
	}
	_ = pw.Close()
	<-done
	if code := send("POST", strings.NewReader(strings.Repeat(" ", 10<<10))); code == http.StatusServiceUnavailable {
		t.Error("the memory was not given back")
	}
}
