package gwclient

import (
	"net/http"
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/grants/grantval"
)

// Every provider's grant_missing denial names the missing pair, and gw prints
// the exact bx add command for it. Before, only GitHub pairs survived parsing.
func TestMissingGrantHintAllProviders(t *testing.T) {
	cases := []struct {
		name string
		need string
		want string
	}{
		{"aws", `{"permission":"aws:ec2:DescribeInstances","target":"us-west-2"}`,
			"; " + grantval.AskPolicy.Text()},
		{"raw", `{"permission":"token:raw","target":"deploy-key"}`, "; " + grantval.AskPolicy.Text()},
		{"token", `{"permission":"token:use","target":"api@https://api.example.com"}`,
			"; " + grantval.AskPolicy.Text()},
		{"ssh", `{"permission":"ssh:box:root:exec","target":"box"}`, "; " + grantval.AskPolicy.Text()},
		{"sign", `{"permission":"sign:commit","target":""}`, "; " + grantval.AskPolicy.Text()},
		{"github", `{"permission":"github:issues:write","target":"Acme/widgets"}`,
			"; " + grantval.AskPolicy.Text()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := parseRemoteAPIError(&http.Response{StatusCode: http.StatusForbidden, Header: make(http.Header)},
				[]byte(`{"error":{"code":"grant_missing","message":"x","need":[`+strings.TrimSuffix(tc.need, "}")+`,"ask":"policy"}]}}`))
			got := FormatClientError(err)
			if !strings.HasPrefix(got, "Baxter error (403 grant_missing): ") || !strings.HasSuffix(got, tc.want) {
				t.Fatalf("FormatClientError = %q, want suffix %q", got, tc.want)
			}
		})
	}
}
func TestPermissionDeniedPrintsGatewayMessage(t *testing.T) {
	parse := func(body string) error {
		return parseRemoteAPIError(&http.Response{StatusCode: http.StatusForbidden, Header: make(http.Header)}, []byte(body))
	}
	err := parse(`{"error":{"code":"permission_denied","message":"#7 is a pull request, not an issue. Use bx gh pr comment 7.\u001b[31m"}}`)
	want := `Baxter error (403 permission_denied): request denied by Baxter policy: #7 is a pull request, not an issue. Use bx gh pr comment 7.`
	if got := FormatClientError(err); !strings.HasPrefix(got, want) || strings.ContainsRune(got, 0x1b) || strings.ContainsRune(err.Error(), 0x1b) {
		t.Fatalf("FormatClientError = %q, want prefix %q and no raw escape", got, want)
	}
	long := parse(`{"error":{"code":"permission_denied","message":"` + strings.Repeat("é", 400) + `"}}`)
	if got := FormatClientError(long); len(got) > 600 || !strings.HasSuffix(got, "é") {
		t.Fatalf("long message not bounded on a rune boundary: %d bytes", len(got))
	}
}
