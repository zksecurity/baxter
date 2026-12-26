//go:build awslive

package e2e_test

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/aws"
	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/credservice"
	"github.com/zksecurity/baxter/internal/secret"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
	stsfake "github.com/zksecurity/baxter/internal/testfixture/sts"
	"github.com/zksecurity/baxter/internal/tokenproxy"
)

// These tests send requests to AWS. See docs/aws-testing.md. Run them with
//
//	GW_AWS_ORACLE=/path/to/aws go test -tags 'e2e awslive' -run TestAWSLive -v ./e2e
func liveAWS(t *testing.T, cfg aws.Config, rules []string, wrap func(http.RoundTripper) http.RoundTripper) (run func(args ...string) commandResult, work string) {
	t.Helper()
	cli := os.Getenv("GW_AWS_ORACLE")
	if !filepath.IsAbs(cli) {
		t.Fatal("set GW_AWS_ORACLE to the absolute path of the AWS CLI")
	}
	root := t.TempDir()
	gw := buildRunGW(t, root)
	bin, work := filepath.Join(root, "bin"), filepath.Join(root, "work")
	for _, dir := range []string{bin, work} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(cli, filepath.Join(bin, "aws")); err != nil {
		t.Fatal(err)
	}
	real, err := tokenproxy.NewOutboundTransport("", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(real.CloseIdleConnections)
	// Some networks need a proxy to reach AWS. Baxter itself never uses one.
	if os.Getenv("GW_AWS_LIVE_PROXY") != "" {
		real = http.DefaultTransport.(*http.Transport).Clone()
	}
	f := newBearerFixtureWithOptions(t, time.Hour, func(c *config.Config) {
		c.AWS = cfg
		c.CredentialGroups["live"] = rules
		c.Access["live"] = &config.AccessEntry{None: true}
	}, []credservice.ManagerOption{credservice.WithAWSTransport(wrap(real))})
	env := append(runTestEnv(root, f.gateway), "PATH="+bin+":/usr/bin:/bin", "BX_AWS_RELAY=1", "AWS_REGION=us-east-1", "AWS_DEFAULT_REGION=us-east-1", "AWS_MAX_ATTEMPTS=1", "AWS_PAGER=")
	if got := runCommand(t, work, append(env, "BX_CLIENT_TOKEN="+enrolled.Token), gw, "init"); got.code != 0 {
		t.Fatal("init:", got.err)
	}
	return func(args ...string) commandResult {
		return runCommand(t, work, env, gw, append([]string{"aws"}, args...)...)
	}, work
}

func fakeRole(t *testing.T) aws.Config {
	sts := stsfake.NewServer(t, time.Now, func(*http.Request, stsfake.Call) bool { return true })
	return aws.Config{RoleARN: "arn:aws:iam::123456789012:role/baxter", Region: "us-east-1", STSEndpointURL: sts.URL,
		AccessKeyID: "fixture-issuer", SecretAccessKey: secret.New("fixture-issuer-secret")}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestAWSLivePublic reads a public bucket. It needs no AWS account: the request is as
// Baxter signs it, but without the signature of the fake role.
func TestAWSLivePublic(t *testing.T) {
	const arn = "arn:aws:s3:::noaa-ghcn-pds"
	run, work := liveAWS(t, fakeRole(t), []string{
		"aws:s3:ListBucket us-east-1@" + arn, "aws:s3:GetObject us-east-1@" + arn + "/*", "aws:s3:GetBucketLocation us-east-1@" + arn,
	}, func(real http.RoundTripper) http.RoundTripper {
		return roundTrip(func(r *http.Request) (*http.Response, error) {
			if r.Header.Get("Authorization") == "" {
				t.Error("Baxter did not sign the request")
			}
			r = r.Clone(r.Context())
			for _, name := range []string{"Authorization", "X-Amz-Security-Token", "X-Amz-Date", "X-Amz-Content-Sha256"} {
				r.Header.Del(name)
			}
			return real.RoundTrip(r)
		})
	})
	for _, tc := range []struct {
		name, args, out, err string
		fails                bool
	}{
		{name: "list", args: "s3api list-objects-v2 --bucket noaa-ghcn-pds --max-items 3", out: "Contents"},
		{name: "ls", args: "s3 ls s3://noaa-ghcn-pds/", out: "ghcnd-stations.txt"},
		{name: "head", args: "s3api head-object --bucket noaa-ghcn-pds --key ghcnd-countries.txt", out: "ContentLength"},
		{name: "download", args: "s3 cp s3://noaa-ghcn-pds/ghcnd-countries.txt countries --only-show-errors"},
		// Larger than 8 MB, so the CLI fetches it in ranges.
		{name: "ranges", args: "s3 cp s3://noaa-ghcn-pds/ghcnd-stations.txt stations --only-show-errors"},
		{name: "range", args: "s3api get-object --bucket noaa-ghcn-pds --key ghcnd-countries.txt --range bytes=0-9 part", out: "bytes 0-9/"},
		{name: "missing", args: "s3api get-object --bucket noaa-ghcn-pds --key no-such-key none", err: "NoSuchKey", fails: true},
		{name: "other bucket", args: "s3api list-objects-v2 --bucket noaa-goes16 --max-items 1", err: "Baxter denied", fails: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := run(strings.Fields(tc.args)...)
			if (got.code != 0) != tc.fails || !strings.Contains(got.out, tc.out) || !strings.Contains(got.err, tc.err) {
				t.Errorf("exit %d\n%.600s\n%s", got.code, got.out, got.err)
			}
		})
	}
	for name, least := range map[string]int64{"countries": 1000, "stations": 8 << 20, "part": 10} {
		if info, err := os.Stat(filepath.Join(work, name)); err != nil || info.Size() < least {
			t.Errorf("%s: %v, %v", name, info, err)
		}
	}
}

// TestAWSLiveUnknownKey sends signed requests with a key that AWS does not know. AWS
// reads the signature before it looks up the key, and refuses a malformed one in
// another way. It needs no AWS account.
func TestAWSLiveUnknownKey(t *testing.T) {
	const account = "us-east-1:123456789012:"
	var answers []string
	run, _ := liveAWS(t, fakeRole(t), []string{
		"aws:sts:GetCallerIdentity us-east-1", "aws:ec2:DescribeInstances us-east-1", "aws:s3:ListAllMyBuckets us-east-1",
		"aws:sqs:ListQueues us-east-1", "aws:lambda:ListFunctions us-east-1", "aws:lambda:GetFunction us-east-1@arn:aws:lambda:" + account + "function:x",
	}, func(real http.RoundTripper) http.RoundTripper {
		return roundTrip(func(r *http.Request) (*http.Response, error) {
			resp, err := real.RoundTrip(r)
			if err != nil {
				return nil, err
			}
			body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			answers = append(answers, r.URL.Host+" "+resp.Status+" "+string(body))
			resp.Body = io.NopCloser(strings.NewReader(string(body)))
			return resp, err
		})
	})
	for args, want := range map[string]string{
		"sts get-caller-identity":               "InvalidClientTokenId",
		"ec2 describe-instances":                "AuthFailure",
		"s3api list-buckets":                    "InvalidAccessKeyId",
		"sqs list-queues":                       "UnrecognizedClientException",
		"lambda list-functions":                 "security token included in the request is invalid",
		"lambda get-function --function-name x": "security token included in the request is invalid",
	} {
		answers = nil
		got := run(strings.Fields(args)...)
		if got.code == 0 || len(answers) != 1 || !strings.Contains(answers[0], want) {
			t.Errorf("%s: exit %d, want %s from AWS, got %.500q\n%s", args, got.code, want, answers, got.err)
		} else {
			t.Logf("%s: %s", args, want)
		}
	}
}

// TestAWSLiveAccount uses the account of docs/aws-live-test.yaml, as its test user.
func TestAWSLiveAccount(t *testing.T) {
	role, bucket := os.Getenv("GW_AWS_LIVE_ROLE"), os.Getenv("GW_AWS_LIVE_BUCKET")
	if role == "" || bucket == "" {
		t.Skip("set GW_AWS_LIVE_ROLE and GW_AWS_LIVE_BUCKET, see docs/aws-testing.md")
	}
	arn := "arn:aws:s3:::" + bucket
	run, work := liveAWS(t, aws.Config{RoleARN: role, Region: "us-east-1"}, []string{
		"aws:sts:GetCallerIdentity us-east-1", "aws:s3:ListBucket us-east-1@" + arn, "aws:s3:GetObject us-east-1@" + arn + "/test/*",
		"aws:s3:PutObject us-east-1@" + arn + "/test/*", "aws:s3:AbortMultipartUpload us-east-1@" + arn + "/test/*", "aws:s3:DeleteObject us-east-1@" + arn + "/test/*",
	}, func(real http.RoundTripper) http.RoundTripper { return real })
	content := strings.Repeat("live test\n", 1<<20) // more than one part
	if err := os.WriteFile(filepath.Join(work, "up"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	object := "s3://" + bucket + "/test/object"
	for _, tc := range []struct {
		args, out, err string
	}{
		{args: "sts get-caller-identity", out: role[strings.LastIndex(role, "/")+1:]},
		{args: "s3 cp up " + object + " --only-show-errors"},
		{args: "s3 ls s3://" + bucket + "/test/", out: "object"},
		{args: "s3 cp " + object + " down --only-show-errors"},
		{args: "s3 cp up s3://" + bucket + "/other/object", err: "Baxter denied"},
		{args: "s3 rm " + object + " --only-show-errors"},
		{args: "s3api head-object --bucket " + bucket + " --key test/object", err: "404"},
	} {
		got := run(strings.Fields(tc.args)...)
		if (got.code != 0) != (tc.err != "") || !strings.Contains(got.out, tc.out) || !strings.Contains(got.err+got.out, tc.err) {
			t.Errorf("aws %s: exit %d\n%.600s\n%s", tc.args, got.code, got.out, got.err)
		}
	}
	if down, err := os.ReadFile(filepath.Join(work, "down")); err != nil || string(down) != content {
		t.Errorf("the download differs: %v", err)
	}
}
