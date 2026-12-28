package config

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/config/cfgval"
)

func TestTokenizeEncryptionKey(t *testing.T) {
	gh, _ := testSSHPrivateKeyPEM(t)
	sign, _ := testSSHPrivateKeyPEM(t)
	base := string(sampleConfigYAML(t, gh, sign))
	parse := func(key string) (*Config, error) {
		return ParseStrict([]byte(base + "\ntokenize:\n  encryption-key: " + key + "\n"))
	}
	for _, text := range []string{"", "   ", "a", "  arbitrary  key λ !  ", "trailing newline\n"} {
		cfg, err := parse(fmt.Sprintf("%q", text))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Tokenize.StorageKey().Reveal() != strings.TrimSpace(text) {
			t.Fatal("only leading and trailing whitespace should be stripped")
		}
		if strings.Contains(fmt.Sprintf("%+v", cfg.Tokenize), "arbitrary") {
			t.Fatal("configuration exposed the encryption key")
		}
	}
}

func TestLifetimesConfigValidation(t *testing.T) {
	ghKey, _ := testSSHPrivateKeyPEM(t)
	signKey, _ := testSSHPrivateKeyPEM(t)
	base := string(sampleConfigYAML(t, ghKey, signKey))
	const globalBlock = "lifetimes:\n  idle: 12h\n"
	global := func(block string) string { return strings.Replace(base, globalBlock, block, 1) }
	day := 24 * time.Hour

	for _, tc := range []struct {
		name string
		raw  string
		// reason is the expected LifetimesError reason; with reason empty
		// and invalidValue and strictFail unset the config is valid.
		reason       LifetimesReason
		path         string
		invalidValue bool
		strictFail   bool
		check        func(*Config) error
	}{
		{name: "Baxter-wide idle only", raw: base, check: func(c *Config) error {
			if c.Lifetimes.Idle.Std() != 12*time.Hour || c.Lifetimes.Max != nil {
				return errors.New("want idle 12h and no max")
			}
			return nil
		}},
		{name: "Baxter-wide idle and max in days", raw: global("lifetimes:\n  idle: 1d\n  max: 7d\n"), check: func(c *Config) error {
			if c.Lifetimes.Idle.Std() != day || c.Lifetimes.Max.Std() != 7*day {
				return errors.New("want idle 1d and max 7d")
			}
			return nil
		}},
		{name: "Baxter-wide max only gives fixed grants", raw: global("lifetimes:\n  max: 7d\n"), check: func(c *Config) error {
			if lt := c.GatewayLifetime(); lt != (GrantLifetime{Max: 7 * day}) {
				return errors.New("want a fixed 7d grant")
			}
			return nil
		}},
		{name: "Baxter-wide idle equal to max", raw: global("lifetimes:\n  idle: 2h\n  max: 2h\n")},
		{name: "derived-ttl beside idle and max", raw: global("lifetimes:\n  idle: 2h\n  max: 2h\n  derived-ttl: 1h\n")},
		{name: "old access key is unknown", raw: global("lifetimes:\n  access: 12h\n"), strictFail: true},
		{name: "default key is unknown", raw: global("lifetimes:\n  default: 12h\n"), strictFail: true},
		{name: "neither idle nor max", raw: global("lifetimes:\n  derived-ttl: 1h\n"), reason: LifetimesMissingIdleOrMax, path: "lifetimes"},
		{name: "Baxter-wide idle above max", raw: global("lifetimes:\n  idle: 12h\n  max: 1h\n"), reason: LifetimesIdleExceedsMax, path: "lifetimes"},
		{name: "Baxter-wide max zero", raw: global("lifetimes:\n  idle: 12h\n  max: 0s\n"), invalidValue: true},
		{name: "Baxter-wide max beyond 365d", raw: global("lifetimes:\n  idle: 12h\n  max: 366d\n"), invalidValue: true},
		{name: "Baxter-wide idle negative", raw: global("lifetimes:\n  idle: -1h\n"), invalidValue: true},
		{name: "Baxter-wide max not a duration", raw: global("lifetimes:\n  idle: 12h\n  max: soon\n"), invalidValue: true},
		{name: "Baxter-wide max an integer", raw: global("lifetimes:\n  idle: 12h\n  max: 5\n"), invalidValue: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.raw == base && tc.name != "Baxter-wide idle only" {
				t.Fatal("replacement did not apply")
			}
			cfg, err := ParseStrict([]byte(tc.raw))
			switch {
			case tc.strictFail:
				if err == nil {
					t.Fatal("config unexpectedly valid")
				}
			case tc.invalidValue:
				if !errors.Is(err, ErrInvalidLifetime) {
					t.Fatalf("err = %v, want ErrInvalidLifetime", err)
				}
			case tc.reason != "":
				var le *LifetimesError
				if !errors.As(err, &le) || le.Reason != tc.reason || le.Path != tc.path || !errors.Is(err, ErrInvalidLifetimes) {
					t.Fatalf("err = %v (%+v), want %s at %s", err, le, tc.reason, tc.path)
				}
			default:
				if err != nil {
					t.Fatalf("valid config refused: %v", err)
				}
				if tc.check != nil {
					if err := tc.check(cfg); err != nil {
						t.Fatal(err)
					}
				}
				return
			}
			if diag := cfgval.Diagnostic(err, "fallback").Error(); diag == "fallback" {
				t.Fatalf("error %v has no public diagnostic", err)
			}
		})
	}
}

func TestGrantLifetimeDefaultAndAdmits(t *testing.T) {
	idle := GrantLifetime{Idle: 15 * time.Minute, Max: time.Hour}
	fixed := GrantLifetime{Max: time.Hour}
	if d, refresh := idle.Default(); d != 15*time.Minute || !refresh {
		t.Errorf("idle default = %v, %v", d, refresh)
	}
	if d, refresh := fixed.Default(); d != time.Hour || refresh {
		t.Errorf("fixed default = %v, %v", d, refresh)
	}
	for _, tc := range []struct {
		lt   GrantLifetime
		d    time.Duration
		want bool
	}{
		{idle, time.Hour, true},
		{idle, time.Hour + time.Second, false},
		{idle, 0, false}, // never
		{GrantLifetime{Idle: time.Hour}, 0, true},
		{GrantLifetime{Idle: time.Hour}, MaxGrantDuration, true},
	} {
		if got := tc.lt.Admits(tc.d); got != tc.want {
			t.Errorf("%+v.Admits(%v) = %v, want %v", tc.lt, tc.d, got, tc.want)
		}
	}
}
