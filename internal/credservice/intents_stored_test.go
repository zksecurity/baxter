package credservice

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/errcode"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
	"github.com/zksecurity/baxter/internal/tokenproxy/secretpolicy"
)

func TestTokenizeDescriptionValidationRejectsHiddenAndPadding(t *testing.T) {
	m, err := newTestManager(t, enrolled.Config(t, storedConfig(), time.Now()), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	p, _ := enrollTestPeer(t, m)

	cases := []struct {
		name string
		desc string
	}{
		{"braille_blank", "staging\u2800secret"},
		{"unicode_tag", "staging" + string(rune(0xE0041)) + "secret"},
		{"variation_selector", "staging\ufe0fsecret"},
		{"bidi_override", "staging\u202esecret"},
		{"leading_space", " leading space"},
		{"trailing_space", "trailing space "},
		{"padding_run", "a" + strings.Repeat(" ", 65) + "b"},
		{"over_length", strings.Repeat("a", secretpolicy.MaxStoredDescriptionBytes+1)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body, _ := json.Marshal(map[string]string{"name": "db-pass", "value": "canary-val", "description": tc.desc})
			rec := control(m, t.Context(), p, http.MethodPost, routeTokenize, string(body))
			prob := controlProblem(t, rec, http.StatusBadRequest)
			if prob.Code != errcode.InvalidRequest {
				t.Fatalf("code = %q, want %q (msg=%q)", prob.Code, errcode.InvalidRequest, prob.Message)
			}
			if !strings.HasPrefix(prob.Message, "Invalid description: ") {
				t.Fatalf("message = %q, want Invalid description prefix", prob.Message)
			}
			if strings.Contains(rec.Body.String(), tc.desc) {
				t.Fatalf("error response echoed rejected description: %s", rec.Body.String())
			}
		})
	}
}
