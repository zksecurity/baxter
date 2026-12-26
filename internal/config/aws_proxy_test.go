package config

import (
	"os"
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/grants"
)

func TestAWSNativePolicy(t *testing.T) {
	const (
		get   = "aws:s3:GetObject"
		obj   = "arn:aws:s3:::example-logs/reports/today"
		exact = "us-west-2@" + obj
	)
	pair, err := grants.ParsePair(get, exact, nil)
	if err != nil || pair.Target.String() != exact {
		t.Fatalf("parse native pair: %v %v", pair, err)
	}
	for rule, want := range map[string]bool{
		get + " *":         true,
		get + " us-west-2": true,
		get + " *@" + obj:  true,
		get + " " + exact:  true,
		get + " eu-west-1": false,
		get + " *@arn:aws:s3:::example-logs/reports/*":       true,
		get + " us-west-2@arn:aws:s3:::example-logs/other/*": false,
		get + " " + exact + "-other":                         false,
		"aws:s3:PutObject *":                                 false,
	} {
		r, err := ParseCredentialRule(rule)
		if err != nil {
			t.Errorf("%s: %v", rule, err)
			continue
		}
		if r.MatchesPair(pair) != want {
			t.Errorf("%s should match=%v", rule, want)
		}
	}
	for _, raw := range []string{"viewer", "viewer@" + obj, "us-west-2", "us-west-2@arn:aws:s3:::example-logs", exact + "*", exact + "/../file", "us-west-2@arn:aws:iam::111122223333:role/test"} {
		if _, err := grants.ParsePair(get, raw, nil); err == nil {
			t.Errorf("accepted native grant %q", raw)
		}
	}
	for _, perm := range []string{"aws:s3:*", "aws:sts:AssumeRole", "aws:ec2:DescribeInstances", "aws:s3:ListBucket"} {
		if _, err := grants.ParsePair(perm, exact, nil); err == nil {
			t.Errorf("accepted %s for %q", perm, exact)
		}
	}
}

// A configuration from before Baxter signed the requests says what to change.
func TestOldAWSConfig(t *testing.T) {
	example, err := os.ReadFile("../../examples/baxter.yaml")
	if err != nil {
		t.Fatal(err)
	}
	const role = "  role-arn: arn:aws:iam::123456789012:role/baxter\n"
	if strings.Count(string(example), role) != 1 {
		t.Fatal("the example does not have the role once")
	}
	_, err = ParseStrict([]byte(strings.Replace(string(example), role, "  templates:\n    ci:\n      role-arn: arn:aws:iam::123456789012:role/ci\n", 1)))
	if err == nil || !strings.Contains(err.Error(), "Set aws.role-arn") {
		t.Errorf("templates: %v", err)
	}
	if _, err := ParseCredentialRule("aws:assume ci"); err == nil || !strings.Contains(err.Error(), "name an action such as aws:s3:GetObject") {
		t.Errorf("aws:assume: %v", err)
	}
}
