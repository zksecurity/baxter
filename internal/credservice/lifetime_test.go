package credservice

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/zksecurity/baxter/internal/config"
)

func TestParseGrantSpec(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  time.Duration
		valid bool
	}{
		{"", 12 * time.Hour, true}, {"default", 12 * time.Hour, true},
		{"1h30m", 90 * time.Minute, true}, {"3d", 72 * time.Hour, true},
		{"1.5d", 36 * time.Hour, true}, {"365d", config.MaxGrantDuration, true},
		{"never", 0, true}, {"366d", 0, false}, {"8761h", 0, false},
		{"0s", 0, false}, {"-1h", 0, false}, {"3days", 0, false},
		{"9999999999999999999d", 0, false},
	} {
		t.Run(tc.input, func(t *testing.T) {
			spec, err := parseGrantSpec(tc.input, nil, config.GrantLifetime{Idle: 12 * time.Hour})
			if (err == nil) != tc.valid || spec.accessDur != tc.want {
				t.Fatalf("parse = %+v, %v", spec, err)
			}
			if tc.valid && spec.refresh != (tc.input != "never") {
				t.Fatalf("normalized refresh = %v", spec.refresh)
			}
		})
	}
}

func TestTimingUseRacesExpiryCallback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mgr := newTimingManager(t, testConfig())
		defer mgr.Close()
		ctx := t.Context()
		for _, offset := range []time.Duration{-time.Nanosecond, 0} {
			identity := newTestIdentity(t, mgr)
			r := timingRequest(t, mgr, identity, "1m", nil)
			approved := approveRequest(t, mgr, r.RequestID)
			pair := timingPair(t)
			passive, err := mgr.Authorize(WithoutGrantActivity(ctx), identity, pair)
			if err != nil {
				t.Fatal(err)
			}
			result := make(chan error, 1)
			go func() {
				time.Sleep(time.Until(approved.ExpiresAt.Add(offset)))
				_, err := mgr.Authorize(ctx, identity, pair)
				result <- err
			}()
			sleepUntil(t, approved.ExpiresAt)
			err = <-result
			synctest.Wait()
			if offset < 0 && (err != nil || isClosed(passive.Done)) {
				t.Fatalf("expiry callback cancelled a pair used before expiry: %v", err)
			}
			if offset == 0 && (err == nil || !isClosed(passive.Done)) {
				t.Fatalf("use at expiry resurrected the pair: %v", err)
			}
		}
	})
}
