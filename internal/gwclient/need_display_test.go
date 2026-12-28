package gwclient

import (
	"net/http"
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/grants/grantval"
)

func parseForbidden(body string) *RemoteAPIError {
	return parseRemoteAPIError(&http.Response{StatusCode: http.StatusForbidden, Header: make(http.Header)}, []byte(body))
}

func TestMissingGrantFollowsPolicyAdvice(t *testing.T) {
	for _, ask := range []grantval.Ask{grantval.AskNobody, grantval.AskPolicy, grantval.AskIntent, grantval.AskNewIntent, "unknown", ""} {
		t.Run(string(ask), func(t *testing.T) {
			need := `{"permission":"token:raw","target":"deploy","ask":"` + string(ask) + `"}`
			e := parseForbidden(`{"error":{"code":"grant_missing","message":"x","need":[` + need + "," + need + `]}}`)
			for _, got := range []string{FormatClientError(e), FormatGitHubAPIError(e)} {
				if !strings.HasSuffix(got, "; "+ask.Text()) || strings.Count(got, ask.Text()) != 1 {
					t.Errorf("%q, want single %q", got, ask.Text())
				}
			}
		})
	}
}
