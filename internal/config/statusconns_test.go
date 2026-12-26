package config

import (
	"errors"
	"strings"
	"testing"
)

// The decrypted config and the locked bootstrap must agree.
func TestStatusPageConnectionsPerAddress(t *testing.T) {
	ghKey, _ := testSSHPrivateKeyPEM(t)
	signKey, _ := testSSHPrivateKeyPEM(t)
	base := string(sampleConfigYAML(t, ghKey, signKey))
	for value, want := range map[string]int{ // 0: refused
		"unset": 64, "": 64, "1": 1, "128": 128,
		"0": 0, "-1": 0, "129": 0, "many": 0, `"32"`: 0, "[32]": 0,
	} {
		t.Run(value, func(t *testing.T) {
			raw := base
			if value != "unset" {
				raw = strings.Replace(base, statusPageKeyLine, statusPageKeyLine+"  max-connections-per-address: "+value+"\n", 1)
				if raw == base {
					t.Fatal("replacement did not apply")
				}
			}
			cfg, err := ParseStrict([]byte(raw))
			bs, bsErr := ParseBootstrapStatusPage([]byte(raw))
			if want == 0 {
				if err == nil || bsErr == nil {
					t.Fatalf("accepted: ParseStrict err = %v, bootstrap err = %v", err, bsErr)
				}
				return
			}
			if err != nil || bsErr != nil {
				t.Fatalf("refused: ParseStrict err = %v, bootstrap err = %v", err, bsErr)
			}
			if got := cfg.StatusPage.EffectiveMaxConnectionsPerAddress(); got != want || bs.MaxConnectionsPerAddress != want {
				t.Fatalf("config = %d, bootstrap = %d, want %d", got, bs.MaxConnectionsPerAddress, want)
			}
		})
	}

	raw := strings.Replace(base, statusPageKeyLine, statusPageKeyLine+"  max-connections-per-address: ENC[AES256_GCM,data:abc,iv:def,tag:ghi,type:int]\n", 1)
	if _, err := ParseBootstrapStatusPage([]byte(raw)); !errors.Is(err, ErrBootstrapConnectionsEncrypted) {
		t.Fatalf("encrypted value: err = %v, want ErrBootstrapConnectionsEncrypted", err)
	}
}
