//go:build awslive

package aws

import (
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// TestAWSLiveSessionLimits checks that AWS itself enforces the policy of a role session. A
// session for one object must not work for another object, action or region, nor after its
// time. See docs/aws-testing.md.
func TestAWSLiveSessionLimits(t *testing.T) {
	role, bucket := os.Getenv("GW_AWS_LIVE_ROLE"), os.Getenv("GW_AWS_LIVE_BUCKET")
	if role == "" || bucket == "" {
		t.Skip("set GW_AWS_LIVE_ROLE and GW_AWS_LIVE_BUCKET, see docs/aws-testing.md")
	}
	signer := NewSigner(Config{RoleARN: role, Region: "us-east-1"}, time.Now)
	send := func(lease *SigningLease, method, target, body string, deadline time.Time, as *SigningLease) int {
		t.Helper()
		r, err := http.NewRequestWithContext(t.Context(), method, "https://baxter.invalid"+ProxyRoute+target, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(target, "sts/") || strings.HasPrefix(target, "ec2/") {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		call, err := (Config{RoleARN: role}).ParseCall(r)
		if err != nil {
			t.Fatal(target, err)
		}
		if as != nil { // sign this call with the session of another one
			lease = NewSigningLease("gr_live_other", call.Permission, call.Target)
			lease.cached, lease.until = as.cached, as.until
		} else if lease.scope != call.Scope {
			t.Fatalf("the lease is for %v and not %v", lease.scope, call.Scope)
		}
		if err := lease.Sign(t.Context(), signer, call, deadline); err != nil {
			t.Fatalf("%s: %v", target, err)
		}
		resp, err := http.DefaultTransport.RoundTrip(call.request.WithContext(t.Context()))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	object := func(action, key string) Target {
		target, err := ParseTarget("aws:s3:"+action, "us-east-1@arn:aws:s3:::"+bucket+"/"+key)
		if err != nil {
			t.Fatal(err)
		}
		return target
	}
	path := func(key string) string { return "s3/us-east-1/" + bucket + "/" + key }
	hour := time.Now().Add(time.Hour)
	for _, key := range []string{"test/a", "test/b"} {
		put := NewSigningLease("gr_live_put", "aws:s3:PutObject", object("PutObject", key))
		if code := send(put, "PUT", path(key), key, hour, nil); code != http.StatusOK {
			t.Fatalf("put %s: HTTP %d", key, code)
		}
		defer func() {
			send(NewSigningLease("gr_live_delete", "aws:s3:DeleteObject", object("DeleteObject", key)), "DELETE", path(key), "", hour, nil)
		}()
	}
	read := NewSigningLease("gr_live_read", "aws:s3:GetObject", object("GetObject", "test/a"))
	if code := send(read, "GET", path("test/a"), "", hour, nil); code != http.StatusOK {
		t.Fatalf("read: HTTP %d", code)
	}
	for name, tc := range map[string][3]string{
		"another object": {"GET", path("test/b"), ""},
		"list":           {"GET", "s3/us-east-1/" + bucket + "?list-type=2", ""},
		"write":          {"PUT", path("test/a"), "x"},
		"delete":         {"DELETE", path("test/a"), ""},
	} {
		if code := send(nil, tc[0], tc[1], tc[2], hour, read); code != http.StatusForbidden && code != http.StatusBadRequest {
			t.Errorf("%s with the session of one object: HTTP %d", name, code)
		}
	}
	// The same action works in the region of the grant only.
	const zones = "Action=DescribeAvailabilityZones&Version=2016-11-15"
	regional := NewSigningLease("gr_live_zones", "aws:ec2:DescribeAvailabilityZones", Target{Region: "us-east-1"})
	if code := send(regional, "POST", "ec2/us-east-1/", zones, hour, nil); code != http.StatusOK {
		t.Fatalf("zones: HTTP %d", code)
	}
	if code := send(nil, "POST", "ec2/eu-west-1/", zones, hour, regional); code != http.StatusForbidden {
		t.Errorf("zones of another region: HTTP %d", code)
	}
	// The policy ends with the grant, before the shortest session of AWS does.
	short := NewSigningLease("gr_live_short", "aws:s3:GetObject", object("GetObject", "test/a"))
	end := time.Now().Add(8 * time.Second)
	if code := send(short, "GET", path("test/a"), "", end, nil); code != http.StatusOK {
		t.Fatalf("short grant: HTTP %d", code)
	}
	time.Sleep(time.Until(end) + 3*time.Second)
	short.until = hour // Baxter would stop here. See that AWS does too.
	if code := send(nil, "GET", path("test/a"), "", hour, short); code != http.StatusForbidden {
		t.Errorf("after the grant ended: HTTP %d", code)
	}
}
