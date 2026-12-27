package aws

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// The result of a function stays as it is, and settings of a function lose their secrets,
// with the role for some actions and with the one for all.
func TestLambdaResponses(t *testing.T) {
	const functions = "lambda/us-east-1/2015-03-31/functions/worker"
	for _, tc := range []struct{ method, path, body, want string }{
		{"POST", functions + "/invocations", `"ok"`, `"ok"`},
		{"POST", functions + "/invocations", `{ "Environment": 1 }`, `{ "Environment": 1 }`},
		{"POST", functions + "/invocations", "", ""},
		{"GET", functions + "/configuration", `{"FunctionName":"worker","Environment":{"KEY":"x"}}`, "{\"FunctionName\":\"worker\"}\n"},
	} {
		for _, full := range []bool{false, true} {
			r := httptest.NewRequest(tc.method, "https://baxter.invalid"+ProxyRoute+tc.path, nil)
			call, err := Config{RoleARN: "arn:aws:iam::123456789012:role/some", FullRoleARN: "arn:aws:iam::123456789012:role/all"}.ParseCall(r)
			if err != nil {
				t.Fatal(tc.path, err)
			}
			if full {
				call.UseFull()
			}
			call.request.Header.Set("Authorization", "signed")
			w := httptest.NewRecorder()
			call.Forward(t.Context(), w, roundTrip(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"X-Amz-Executed-Version": {"7"}}, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			}))
			if w.Code != http.StatusOK || w.Body.String() != tc.want {
				t.Errorf("%s %s, full %t: %d %q, want %q", tc.method, tc.path, full, w.Code, w.Body, tc.want)
			}
			if strings.HasSuffix(tc.path, "/invocations") && w.Header().Get("X-Amz-Executed-Version") != "7" {
				t.Errorf("full %t: the version is missing", full)
			}
		}
	}
}

// What the transport received before a revoke does not go to the agent after it.
func TestForwardEndsWithGrant(t *testing.T) {
	r := httptest.NewRequest("GET", "https://baxter.invalid"+ProxyRoute+"s3/us-east-1/bucket/key", nil)
	call, err := Config{RoleARN: "arn:aws:iam::123456789012:role/some"}.ParseCall(r)
	if err != nil {
		t.Fatal(err)
	}
	call.request.Header.Set("Authorization", "signed")
	ctx, revoke := context.WithCancel(t.Context())
	w := &revokingWriter{httptest.NewRecorder(), revoke}
	defer func() {
		if recover() != http.ErrAbortHandler || w.Body.Len() != 0 {
			t.Errorf("%d bytes after the revoke", w.Body.Len())
		}
	}()
	call.Forward(ctx, w, roundTrip(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("secret"))}, nil
	}))
}

// revokingWriter revokes when the answer starts.
type revokingWriter struct {
	*httptest.ResponseRecorder
	revoke func()
}

func (w *revokingWriter) WriteHeader(status int) {
	w.revoke()
	w.ResponseRecorder.WriteHeader(status)
}

// The same for metadata, which Baxter reads as a whole before it answers.
func TestLambdaMetadataEndsWithGrant(t *testing.T) {
	const metadata = `{"FunctionName":"secret"}`
	for _, when := range []string{"while AWS answers", "while Baxter answers"} {
		t.Run(when, func(t *testing.T) {
			ctx, revoke := context.WithCancel(t.Context())
			w := &revokingWriter{httptest.NewRecorder(), func() {}}
			var body io.Reader = strings.NewReader(metadata)
			if when == "while AWS answers" {
				body = readerFunc(func(p []byte) (int, error) { revoke(); return copy(p, metadata), io.EOF })
			} else {
				w.revoke = revoke
			}
			defer func() {
				if err := recover(); err != nil && err != http.ErrAbortHandler || strings.Contains(w.Body.String(), "secret") {
					t.Errorf("%v, and after the revoke: %s", err, w.Body)
				}
			}()
			lambdaMetadata(ctx, w, &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(body)})
		})
	}
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }
