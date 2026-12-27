//go:build e2e

package e2e_test

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// A bearer that is issued after a policy allowed one request must not allow others.
func TestIntegrationSecondBearerUnderPolicy(t *testing.T) {
	f := newConfiguredBearerFixture(t, time.Hour, nil)
	var asked struct {
		RequestID string `json:"request_id"`
	}
	f.gateway.expect(t, f.owner, "/gw/v1/intents", "", map[string]any{"policy": strings.Join([]string{
		`allow() :- request("hcloud", "fixture", "GET", "/v1/servers").`,
		`allow() :- request("cloudflare", "example.com", "GET").`,
		`allow() :- request("secret.use", "fixture", _, "GET", "/echo").`,
	}, "\n")}, http.StatusOK, &asked)
	f.approve(t, asked.RequestID)
	records := forwardRoute(f.cf.Server.URL) + "/client/v4/zones/" + f.cf.ZoneID("example.com") + "/dns_records"
	api := forwardRoute(f.upstream.URL)
	for _, c := range [][4]string{
		{"secret", "token/fixture@" + f.upstream.URL, "GET " + api + "/echo", "GET " + api + "/gzip"},
		{"cloudflare", "cloudflare/dns@example.com", "GET " + records, "POST " + records},
		{"hetzner", "hetzner/fixture", "GET /hcloud/fixture/v1/servers", "GET /hcloud/fixture/v1/networks"},
	} {
		t.Run(c[0], func(t *testing.T) {
			send := func(request string, want int) {
				method, path, _ := strings.Cut(request, " ")
				b := f.issue(t, c[1], "")
				f.request(t, f.owner, method, path, b.Token, want)
			}
			send(c[2], http.StatusOK)
			send(c[3], http.StatusForbidden)
		})
	}
}
