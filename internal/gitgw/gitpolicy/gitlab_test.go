package gitpolicy

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestGitLabVisibility(t *testing.T) {
	const base = `{"id":123,"path_with_namespace":"Team/Nested/Widgets","visibility":"public"`
	const open = base + `,"repository_access_level":"enabled"}`
	for _, tc := range []struct {
		name       string
		status     int
		body       string
		want, fail bool
	}{
		{"public", 200, open, true, false},
		{"members only", 200, base + `,"repository_access_level":"private"}`, false, false},
		{"disabled", 200, base + `,"repository_access_level":"disabled"}`, false, false},
		{"unknown", 200, base + `,"repository_access_level":"unknown"}`, false, false},
		{"private", 200, `{"id":12,"path_with_namespace":"team/nested/widgets","visibility":"private"}`, false, false},
		{"internal", 200, `{"id":12,"path_with_namespace":"team/nested/widgets","visibility":"internal","repository_access_level":"enabled"}`, false, false},
		{"other namespace", 200, `{"id":12,"path_with_namespace":"team/widgets","visibility":"public","repository_access_level":"enabled"}`, false, true},
		{"hidden", 404, "", false, false},
		{"redirect", 302, "", false, true},
		{"rate limit", 429, "", false, true},
		{"login page", 200, "<html>", false, true},
		{"repeated key", 200, base + `,"visibility":"private","repository_access_level":"enabled"}`, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != "GET" || r.URL.EscapedPath() != "/api/v4/projects/team%2Fnested%2Fwidgets" || r.URL.RawQuery != "" {
					t.Error("unexpected request")
				}
				for _, h := range []string{"Authorization", "Cookie", "Private-Token"} {
					if r.Header.Get(h) != "" {
						t.Errorf("unexpected %s", h)
					}
				}
				w.Header().Set("Location", "/moved")
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.body)
			}))
			defer srv.Close()
			got, err := gitLabPublic(t.Context(), srv.URL+"/", "team/nested/widgets", srv.Client().Transport)
			if got != tc.want || (err != nil) != tc.fail || calls.Load() != 1 {
				t.Errorf("public=%v err=%v lookups=%d", got, err, calls.Load())
			}
		})
	}
}

func TestGitLabBranchVisibility(t *testing.T) {
	// Anonymous GitLab.com project responses omit repository_access_level.
	const project = `{"id":123,"path_with_namespace":"Team/Nested/Widgets","visibility":"public"}`
	const branch = `{"name":"main","commit":{"id":"3a032238ef0bc1628516b18abbf34472d03c1a58"}}`
	for _, tc := range []struct {
		name       string
		status     int
		body       string
		want, fail bool
	}{
		{"readable", 200, "[" + branch + "]", true, false},
		{"empty repository", 200, "[]", true, false},
		{"members only", 404, "{}", false, false},
		{"rate limit", 429, "", false, true},
		{"redirect", 302, "", false, true},
		{"login page", 200, "<html>", false, true},
		{"null", 200, "null", false, true},
		{"bad branch", 200, `[{"name":"main"}]`, false, true},
		{"invalid page size", 200, "[" + branch + "," + branch + "]", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Header.Get("Private-Token") != "" {
					t.Error("expected an unauthenticated GET")
				}
				switch calls.Add(1) {
				case 1:
					if r.RequestURI != "/api/v4/projects/team%2Fnested%2Fwidgets" {
						t.Error("expected a project lookup by path")
					}
					fmt.Fprint(w, project)
				case 2:
					if r.RequestURI != "/api/v4/projects/123/repository/branches?per_page=1" {
						t.Error("expected a branch lookup by project ID")
					}
					w.Header().Set("Location", "/elsewhere")
					w.WriteHeader(tc.status)
					fmt.Fprint(w, tc.body)
				default:
					t.Error("unexpected extra request")
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			got, err := gitLabPublic(t.Context(), srv.URL, "team/nested/widgets", srv.Client().Transport)
			if got != tc.want || (err != nil) != tc.fail || calls.Load() != 2 {
				t.Errorf("public=%v err=%v lookups=%d", got, err, calls.Load())
			}
		})
	}
}
