package aws

import (
	"io"
	"testing"
)

func TestFullRoleSelection(t *testing.T) {
	const full = "arn:aws:iam::123456789012:role/baxter-full"
	cfg := Config{RoleARN: executionRole, FullRoleARN: full}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{executionRole, "arn:aws:iam::999999999999:role/other", "invalid"} {
		if (Config{RoleARN: executionRole, FullRoleARN: invalid}).Validate() == nil {
			t.Errorf("accepted %q", invalid)
		}
	}
	const route = "ec2/us-east-1/"
	const body = "Action=DescribeImages&Version=2016-11-15"
	req := nativeRequest("POST", route, body)
	if _, err := (Config{RoleARN: executionRole}).ParseCall(req); err == nil {
		t.Fatal("unmodeled action without full role")
	}
	c, err := cfg.ParseCall(nativeRequest("POST", route, body))
	if err != nil || c.Permission != PermFull || c.Target != (Target{}) {
		t.Fatal("expected targetless full grant", err)
	}
	got, err := io.ReadAll(c.request.Body)
	if err != nil || string(got) != body {
		t.Error("original request lost during scope detection")
	}
	c, err = cfg.ParseCall(nativeRequest("POST", route, "Action=DescribeInstances&Version=2016-11-15"))
	if err != nil || c.Permission != "aws:ec2:DescribeInstances" {
		t.Fatal("did not prefer scoped role", err)
	}
	for _, path := range []string{"unknown/us-east-1/", "s3/other.example.com/", "iam/us-east-1/?X-Amz-Signature=x"} {
		if _, err := cfg.ParseCall(nativeRequest("GET", path, "")); err == nil {
			t.Errorf("accepted %s", path)
		}
	}
	if _, err := ProxyPath("sqs", "us-east-1", endpointPrefix+"bedrock-runtime/"); err == nil {
		t.Error("accepted a different signing service")
	}
}

// An ARN in a path is one segment, with its slashes encoded. In a key of S3 they are the same.
func TestFullRoleKeepsEncodedSlashes(t *testing.T) {
	cfg := Config{FullRoleARN: "arn:aws:iam::123456789012:role/baxter-full"}
	for path, want := range map[string]string{
		"eks/us-east-1/tags/arn%3Aaws%3Aeks%3Aus-east-1%3A1%3Acluster%2Fdev": "/tags/arn%3Aaws%3Aeks%3Aus-east-1%3A1%3Acluster%2Fdev",
		"eks/us-east-1/tags/arn:aws:eks:us-east-1:1:cluster%2fdev":           "/tags/arn%3Aaws%3Aeks%3Aus-east-1%3A1%3Acluster%2Fdev",
		"eks/us-east-1/clusters/dev/node-groups":                             "/clusters/dev/node-groups",
		"s3/us-east-1/bucket/a%2Fb%20c":                                      "/bucket/a/b%20c",
	} {
		c, err := cfg.ParseCall(nativeRequest("GET", path, ""))
		if err != nil {
			t.Fatal(path, err)
		}
		if got := c.request.URL.EscapedPath(); got != want {
			t.Errorf("%s became %s, want %s", path, got, want)
		}
	}
}

// Without this, a refused request with x-id would be one for the full role.
func TestOperationNameInQuery(t *testing.T) {
	cfg := Config{RoleARN: executionRole, FullRoleARN: "arn:aws:iam::123456789012:role/baxter-full"}
	c, err := cfg.ParseCall(nativeRequest("GET", "s3/us-east-1/example-bucket/a?x-id=GetObject", ""))
	if err != nil || c.Permission != "aws:s3:GetObject" || c.request.URL.RawQuery != "" {
		t.Errorf("%+v, %v", c, err)
	}
	// The name decides nothing.
	if c, err = cfg.ParseCall(nativeRequest("DELETE", "s3/us-east-1/example-bucket/a?x-id=GetObject", "")); err != nil || c.Permission != "aws:s3:DeleteObject" {
		t.Errorf("%+v, %v", c, err)
	}
	if _, err := cfg.ParseCall(nativeRequest("POST", "lambda/us-east-1/2021-11-15/functions/worker/response-streaming-invocations", "")); err == nil {
		t.Error("a function would run, and its result would be lost")
	}
}
