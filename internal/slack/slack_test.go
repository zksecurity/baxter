package slack_test

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/secret"
	"github.com/zksecurity/baxter/internal/slack"
	"github.com/zksecurity/baxter/internal/testfixture/slacktest"
)

func client(s *slacktest.Server) *slack.Client {
	return slack.New(slacktest.Token, slacktest.Workspace, s.Client())
}

func post(t *testing.T, c *slack.Client) error {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	return c.Post(ctx, slacktest.Channel, "text")
}

func TestPostChecksTheTokenOnce(t *testing.T) {
	s := slacktest.New(t)
	c := client(s)
	for range 2 {
		if err := post(t, c); err != nil {
			t.Fatal(err)
		}
	}
	sent := s.Posted()
	if s.Count("auth.test") != 1 || len(sent) != 2 || sent[0].Get("unfurl_links") != "false" || sent[0].Get("unfurl_media") != "false" {
		t.Errorf("calls %v, posts %v", s.Calls, sent)
	}
}

func TestWrongIdentityNeverPosts(t *testing.T) {
	for name, tc := range map[string]struct {
		team, bot, token, want string
	}{
		"workspace":  {"T0OTHER00", "B0BAXTER0", "xoxb-example", slack.CodeWrongWorkspace},
		"no team":    {"", "B0BAXTER0", "xoxb-example", slack.CodeWrongWorkspace},
		"no bot":     {slacktest.Workspace, "", "xoxb-example", slack.CodeNotBot},
		"user token": {slacktest.Workspace, "B0BAXTER0", "xoxp-example", slack.CodeNotBot},
	} {
		t.Run(name, func(t *testing.T) {
			s := slacktest.New(t)
			s.Team, s.BotID = tc.team, tc.bot
			c := slack.New(secret.New(tc.token), slacktest.Workspace, s.Client())
			if err := post(t, c); slack.Code(err) != tc.want || len(s.Posted()) != 0 {
				t.Errorf("got %v", err)
			}
		})
	}
}

// answer makes the server fail for a method.
func answer(s *slacktest.Server, method string, times int, reply func(http.ResponseWriter)) {
	s.Answer = func(w http.ResponseWriter, m string, _ url.Values) bool {
		if m != method || times == 0 {
			return false
		}
		times--
		reply(w)
		return true
	}
}

func TestOnlyARateLimitIsRepeated(t *testing.T) {
	body := func(status int, text string) func(http.ResponseWriter) {
		return func(w http.ResponseWriter) {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(text))
		}
	}
	limit := func(after string) func(http.ResponseWriter) {
		return func(w http.ResponseWriter) {
			w.Header().Set("Retry-After", after)
			w.WriteHeader(http.StatusTooManyRequests)
		}
	}
	for name, tc := range map[string]struct {
		times int
		reply func(http.ResponseWriter)
		want  string // empty if it is posted
		calls int
	}{
		"limited once":    {1, limit("0"), "", 2},
		"always limited":  {9, limit("0"), slack.CodeRateLimited, 3},
		"limited too far": {9, limit("600"), slack.CodeRateLimited, 1},
		"server error":    {1, body(502, "secret page"), slack.CodeNoAnswer, 1},
		"not JSON":        {1, body(200, "<html>"), slack.CodeNoAnswer, 1},
		"redirect": {1, func(w http.ResponseWriter) {
			w.Header().Set("Location", "https://evil.example/")
			w.WriteHeader(http.StatusFound)
		}, slack.CodeNoAnswer, 1},
		"refused":     {1, body(200, `{"ok":false,"error":"not_in_channel"}`), "not_in_channel", 1},
		"prose error": {1, body(200, `{"ok":false,"error":"Bad token xoxb-example"}`), "unknown_error", 1},
	} {
		t.Run(name, func(t *testing.T) {
			s := slacktest.New(t)
			answer(s, "chat.postMessage", tc.times, tc.reply)
			err := post(t, client(s))
			if tc.want == "" && err != nil || tc.want != "" && slack.Code(err) != tc.want {
				t.Errorf("got %v, want %q", err, tc.want)
			}
			if err != nil && (strings.Contains(err.Error(), "xoxb") || strings.Contains(err.Error(), "secret")) {
				t.Errorf("the error leaks: %v", err)
			}
			if n := s.Count("chat.postMessage"); n != tc.calls {
				t.Errorf("%d calls, want %d", n, tc.calls)
			}
		})
	}
}

func TestIDsAndEscaping(t *testing.T) {
	if slack.ValidChannel("#general") || slack.ValidChannel("C0EXAMPLE\n") || slack.ValidMember("alice") ||
		slack.ValidTimestamp("1767225600.0001") || slack.ValidWorkspace("acme.slack.com") {
		t.Error("accepted a name")
	}
	if got := slack.Escape("<!channel> & <@U1>"); got != "&lt;!channel&gt; &amp; &lt;@U1&gt;" {
		t.Error(got)
	}
	at, ok := slack.Time("1767225600.000100")
	if !ok || !at.Equal(time.Unix(1767225600, 100_000)) {
		t.Error(at)
	}
}
