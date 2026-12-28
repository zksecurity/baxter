package config

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/agentpki"
)

func TestParseBootstrapStatusPage(t *testing.T) {
	raw := []byte(`instance: gw1
status-page:
  addr: 127.0.0.1:8444
  cert: /tmp/s.crt
  key: /tmp/s.key
idp:
  issuer: https://idp.example.com
  client-id: gw-ui
owner: alice
`)
	bs, err := ParseBootstrapStatusPage(raw)
	if err != nil {
		t.Fatalf("ParseBootstrapStatusPage: %v", err)
	}
	if bs.Addr != "127.0.0.1:8444" || bs.Cert != "/tmp/s.crt" || bs.Key.Reveal() != "/tmp/s.key" {
		t.Fatalf("unexpected bootstrap values: %+v", bs)
	}
	if bs.Owner != "alice" {
		t.Errorf("owner %q", bs.Owner)
	}
	if minimal, err := ParseBootstrapStatusPage([]byte("instance: gw1\nstatus-page:\n  addr: 127.0.0.1:8444\n  cert: /tmp/s.crt\n  key: /tmp/s.key\n")); err != nil || minimal.UIClientID != "baxter-gw1-ui" {
		t.Fatalf("minimal bootstrap = %+v, %v", minimal, err)
	}
	statusOnly := []byte("\nstatus-page:\n  addr: 100.64.0.10:8444\n  cert: /etc/baxter/certs/ui.example.internal.crt\n  key: /etc/baxter/certs/ui.example.internal.key\n")
	if only, err := ParseBootstrapStatusPage(statusOnly); err != nil || only.Addr != "100.64.0.10:8444" || only.Cert != "/etc/baxter/certs/ui.example.internal.crt" || only.Key.Reveal() != "/etc/baxter/certs/ui.example.internal.key" {
		t.Fatalf("status-page-only bootstrap = %+v, %v", only, err)
	}
	withHTTPSBase := append(append([]byte(nil), statusOnly...), []byte("  base-url: https://ui.example.internal:8444/\n")...)
	if bsHTTPS, err := ParseBootstrapStatusPage(withHTTPSBase); err != nil || bsHTTPS.EffectiveBaseURL() != "https://ui.example.internal:8444" {
		t.Fatalf("https status-page.base-url bootstrap = %+v, %v", bsHTTPS, err)
	}

	for name, bad := range map[string]string{
		"encrypted status-page.key":      strings.Replace(string(statusOnly), "/etc/baxter/certs/ui.example.internal.key", "ENC[AES256_GCM,data:xyz,iv:def,tag:ghi,type:str]", 1),
		"encrypted status-page.base-url": string(statusOnly) + "  base-url: ENC[AES256_GCM,data:abc]\n",
		"http status-page.base-url":      string(statusOnly) + "  base-url: http://ui.example.internal\n",
		"path in status-page.base-url":   string(statusOnly) + "  base-url: https://ui.example.internal/ui\n",
		"query in status-page.base-url":  string(statusOnly) + "  base-url: https://ui.example.internal?x=1\n",
		"multiple owners":                strings.Replace(string(raw), "owner: alice", "owner: [alice, bob]", 1),
		"padded owner":                   strings.Replace(string(raw), "owner: alice", `owner: " alice"`, 1),
	} {
		if _, err := ParseBootstrapStatusPage([]byte(bad)); err == nil {
			t.Fatalf("expected error for %s", name)
		}
	}
}
func TestParseBootstrapClientCACert(t *testing.T) {
	ca, err := agentpki.GenerateCA("bootstrap test CA", time.Now().UTC(), agentpki.DefaultCAValidity)
	if err != nil {
		t.Fatal(err)
	}
	indent := func(s string) string {
		return "    " + strings.ReplaceAll(strings.TrimRight(s, "\n"), "\n", "\n    ")
	}

	valid := "agent-identity:\n  name-state-dir: ENC[AES256_GCM,data:abc]\n  namespace-id: ENC[AES256_GCM,data:def]\n  # baxter-bootstrap\n  ca-cert: |\n" +
		indent(string(ca.CertPEM)) + "\n  ca-key: ENC[AES256_GCM,data:secret]\n"
	cert, err := ParseBootstrapClientCACert([]byte(valid))
	if err != nil {
		t.Fatalf("ParseBootstrapClientCACert valid: %v", err)
	}
	if agentpki.SPKIDigest(cert.RawSubjectPublicKeyInfo) != ca.SPKIDigest {
		t.Fatalf("parsed cert SPKI = %q, want %q", agentpki.SPKIDigest(cert.RawSubjectPublicKeyInfo), ca.SPKIDigest)
	}

	for name, raw := range map[string]string{
		"omitted agent-identity": "instance: gw1\n",
		"null agent-identity":    "instance: gw1\nagent-identity: null\n",
	} {
		t.Run(name, func(t *testing.T) {
			got, err := ParseBootstrapClientCACert([]byte(raw))
			if err != nil || got != nil {
				t.Fatalf("ParseBootstrapClientCACert(%s) = (%v, %v), want (nil, nil)", name, got, err)
			}
		})
	}

	cases := []struct {
		name      string
		raw       string
		wantErr   error
		wantSub   string
		forbidSub string
	}{
		{
			name:    "missing ca-cert",
			raw:     "agent-identity:\n  ca-key: ENC[AES256_GCM,data:secret]\n",
			wantErr: ErrBootstrapCACertMissing,
			wantSub: "# baxter-bootstrap",
		},
		{
			name:    "empty ca-cert",
			raw:     "agent-identity:\n  ca-cert: \"\"\n",
			wantErr: ErrBootstrapCACertMissing,
		},
		{
			name:    "null ca-cert",
			raw:     "agent-identity:\n  ca-cert: null\n",
			wantErr: ErrBootstrapCACertMissing,
		},
		{
			name:    "encrypted ca-cert",
			raw:     "agent-identity:\n  ca-cert: ENC[AES256_GCM,data:xyz,iv:def,tag:ghi,type:str]\n  ca-key: ENC[AES256_GCM,data:secret]\n",
			wantErr: ErrBootstrapCACertEncrypted,
			wantSub: "# baxter-bootstrap",
		},
		{
			name:    "encrypted agent-identity scalar",
			raw:     "agent-identity: ENC[AES256_GCM,data:xyz]\n",
			wantErr: ErrBootstrapCACertEncrypted,
			wantSub: "# baxter-bootstrap",
		},
		{
			name:      "private key pasted into ca-cert",
			raw:       "agent-identity:\n  ca-cert: |\n" + indent(string(ca.KeyPEM)) + "\n",
			wantErr:   ErrBootstrapCACertInvalid,
			forbidSub: "BEGIN PRIVATE KEY",
		},
		{
			name:    "non-PEM ca-cert",
			raw:     "agent-identity:\n  ca-cert: not-a-pem\n",
			wantErr: ErrBootstrapCACertInvalid,
		},
		{
			name:    "non-mapping agent-identity",
			raw:     "agent-identity:\n  - list-entry\n",
			wantErr: ErrBootstrapCACertInvalid,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseBootstrapClientCACert([]byte(tc.raw))
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("ParseBootstrapClientCACert err = %v, want %v", err, tc.wantErr)
			}
			if tc.wantSub != "" && !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("err %q missing %q", err.Error(), tc.wantSub)
			}
			if tc.forbidSub != "" && strings.Contains(err.Error(), tc.forbidSub) {
				t.Fatalf("err %q leaked %q", err.Error(), tc.forbidSub)
			}
		})
	}
}
