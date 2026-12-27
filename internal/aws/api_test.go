package aws

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Baxter says an action only if the service looks for it where Baxter does.
func TestAPIRequest(t *testing.T) {
	const form, target = "application/x-www-form-urlencoded", "X-Amz-Target"
	for _, tc := range []struct {
		method, path, body, target string
		want                       APIRequest
	}{
		{"POST", "dynamodb/eu-west-1/", `{"TableName":"t"}`, "DynamoDB_20120810.GetItem", APIRequest{"dynamodb", "eu-west-1", "POST", "/", "GetItem"}},
		{"POST", "iam/us-east-1/", "Action=ListUsers&Version=2010-05-08", "", APIRequest{"iam", "us-east-1", "POST", "/", "ListUsers"}},
		{"GET", "cloudfront/us-east-1/2020-05-31/distribution?Marker=x", "", "", APIRequest{"cloudfront", "us-east-1", "GET", "/2020-05-31/distribution?Marker=x", ""}},
		// Two actions, or one where the service does not look.
		{"POST", "iam/us-east-1/", "Action=DeleteUser&Action=ListUsers", "", APIRequest{"iam", "us-east-1", "POST", "/", ""}},
		{"POST", "iam/us-east-1/", "Action=DeleteUser", "X.ListUsers", APIRequest{"iam", "us-east-1", "POST", "/", ""}},
		{"POST", "dynamodb/eu-west-1/", "Action=DeleteTable", "DynamoDB_20120810.GetItem", APIRequest{"dynamodb", "eu-west-1", "POST", "/", ""}},
		{"POST", "dynamodb/eu-west-1/", "Action=GetItem", "", APIRequest{"dynamodb", "eu-west-1", "POST", "/", ""}},
		{"POST", "cloudfront/us-east-1/", "{}", "X.GetThing", APIRequest{"cloudfront", "us-east-1", "POST", "/", ""}},
		{"POST", "dynamodb/eu-west-1/x", "{}", "DynamoDB_20120810.GetItem", APIRequest{"dynamodb", "eu-west-1", "POST", "/x", ""}},
		{"POST", "dynamodb/eu-west-1/", "{}", "DynamoDB_20120810.Get Item", APIRequest{"dynamodb", "eu-west-1", "POST", "/", ""}},
	} {
		r := httptest.NewRequest(tc.method, "https://baxter.invalid"+ProxyRoute+tc.path, strings.NewReader(tc.body))
		if tc.target != "" {
			r.Header.Set(target, tc.target)
		} else if tc.body != "" {
			r.Header.Set("Content-Type", form)
		}
		if tc.body == "" {
			r.Body, r.ContentLength = http.NoBody, 0
		}
		call, err := Config{FullRoleARN: "arn:aws:iam::123456789012:role/all"}.ParseCall(r)
		if err != nil {
			t.Errorf("%s %s: %v", tc.method, tc.path, err)
			continue
		}
		if got := call.API(); got != tc.want {
			t.Errorf("got %+v, want %+v", got, tc.want)
		}
		if call.request.Body != nil {
			if sent, _ := io.ReadAll(call.request.Body); string(sent) != tc.body {
				t.Errorf("sends %q instead of %q", sent, tc.body)
			}
		}
	}
	for name := range targetServices {
		if _, ok := endpoints[name]; !ok || formServices[name] || scopedServices[name] {
			t.Errorf("%s is not a service of this kind", name)
		}
	}
	for name := range formServices {
		if _, ok := endpoints[name]; !ok || scopedServices[name] {
			t.Errorf("%s is not a service of this kind", name)
		}
	}
}
