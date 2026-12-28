package credservice

import (
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zksecurity/baxter/internal/config"
)

func TestParseGrantSpecMaximum(t *testing.T) {
	capped := config.GrantLifetime{Idle: 30 * time.Minute, Max: time.Hour}
	fixed := config.GrantLifetime{Max: time.Hour}
	no := false
	for _, tc := range []struct {
		input       string
		refresh     *bool
		lt          config.GrantLifetime
		want        time.Duration
		wantRefresh bool
		wantErr     error
	}{
		{"", nil, capped, 30 * time.Minute, true, nil},
		{"default", nil, capped, 30 * time.Minute, true, nil},
		{"", &no, capped, 30 * time.Minute, false, nil},
		// A lifetime at the maximum is fixed: refreshing could not
		// extend it.
		{"1h", nil, capped, time.Hour, false, nil},
		{"59m", nil, capped, 59 * time.Minute, true, nil},
		{"61m", nil, capped, 0, false, errLifetimeExceedsMax},
		{"1d", nil, capped, 0, false, errLifetimeExceedsMax},
		{"never", nil, capped, 0, false, errLifetimeExceedsMax},
		{"bogus", nil, capped, 0, false, errInvalidLifetime},
		// Only a maximum: a fixed grant for it, and an explicit shorter
		// lifetime is fixed too.
		{"", nil, fixed, time.Hour, false, nil},
		{"20m", nil, fixed, 20 * time.Minute, false, nil},
		{"2h", nil, fixed, 0, false, errLifetimeExceedsMax},
		{"never", nil, config.GrantLifetime{Idle: time.Hour}, 0, false, nil},
	} {
		spec, err := parseGrantSpec(tc.input, tc.refresh, tc.lt)
		if !errors.Is(err, tc.wantErr) || (err == nil && (spec.accessDur != tc.want || spec.refresh != tc.wantRefresh || spec.maxDur != tc.lt.Max)) {
			t.Errorf("parseGrantSpec(%q, %v, %+v) = %+v, %v; want %v refresh %t, %v", tc.input, tc.refresh, tc.lt, spec, err, tc.want, tc.wantRefresh, tc.wantErr)
		}
	}
}

func TestLifetimeMaximumGovernsReviewedPolicies(t *testing.T) {
	for _, tc := range []struct {
		name     string
		idle     time.Duration
		lifetime string
		refresh  *bool
		initial  time.Duration
		sliding  bool
	}{
		{"sliding default", 30 * time.Minute, "", nil, 30 * time.Minute, true},
		{"shorter policy", 30 * time.Minute, "20m", nil, 20 * time.Minute, true},
		{"short fixed policy", 30 * time.Minute, "20m", new(false), 20 * time.Minute, false},
		{"fixed at maximum", 30 * time.Minute, "1h", nil, time.Hour, false},
		{"no idle", 0, "", nil, time.Hour, false},
		{"maximum below idle", 2 * time.Hour, "", nil, time.Hour, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cfg := testConfig()
				cfg.Lifetimes.Idle = nil
				if tc.idle != 0 {
					cfg.Lifetimes.Idle = new(config.Lifetime(tc.idle))
				}
				cfg.Lifetimes.Max = new(config.Lifetime(time.Hour))
				mgr := newTimingManager(t, cfg)
				defer mgr.Close()
				id := newTestIdentity(t, mgr)
				for _, bad := range []string{"never", "61m"} {
					if _, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Policy: readPolicy, Lifetime: bad}); err == nil {
						t.Fatalf("accepted lifetime %s", bad)
					}
				}
				pending := timingRequest(t, mgr, id, tc.lifetime, tc.refresh)
				if pending.Refresh != tc.sliding || pending.MaxLifetime != "1h" {
					t.Fatalf("terms = %+v", pending.CreateIntentResult)
				}
				now := time.Now()
				approved := approveRequest(t, mgr, pending.RequestID)
				if !approved.ExpiresAt.Equal(now.Add(tc.initial)) {
					t.Fatalf("initial duration = %v", approved.ExpiresAt.Sub(now))
				}
				end := now.Add(tc.initial)
				if tc.sliding {
					end = now.Add(time.Hour)
				}
				for time.Now().Add(10 * time.Minute).Before(end) {
					time.Sleep(10 * time.Minute)
					a, err := mgr.Authorize(t.Context(), id, timingPair(t))
					if err != nil {
						t.Fatalf("after %v: %v", time.Since(now), err)
					}
					if a.ExpiresAt.After(end) {
						t.Fatalf("use exceeded hard deadline by %v", a.ExpiresAt.Sub(end))
					}
				}
				sleepUntil(t, end.Add(-time.Nanosecond))
				last, err := mgr.Authorize(t.Context(), id, timingPair(t))
				if err != nil {
					t.Fatal(err)
				}
				sleepUntil(t, end)
				if _, err := mgr.Authorize(t.Context(), id, timingPair(t)); err == nil || !isClosed(last.Done) {
					t.Fatalf("access survived its maximum: %v", err)
				}
			})
		})
	}
}

func TestIndependentPolicyActivity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := concConfig(t)
		cfg.Lifetimes.Idle = new(config.Lifetime(time.Minute))
		m := newConcManager(t, cfg)
		id := newTestIdentity(t, m)
		approveRules(t, m, id, readPolicy)
		approveRules(t, m, id, signPolicy)
		pair := concPair(t, "sign:commit", "")
		sign, err := m.Authorize(t.Context(), id, pair)
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(40 * time.Second)
		if _, err := m.Authorize(t.Context(), id, timingPair(t)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Second)
		synctest.Wait()
		if _, err := m.Authorize(t.Context(), id, pair); err == nil || !isClosed(sign.Done) {
			t.Fatal("unrelated activity kept signing active")
		}
		if _, err := m.Authorize(t.Context(), id, timingPair(t)); err != nil {
			t.Fatal(err)
		}
	})
}
