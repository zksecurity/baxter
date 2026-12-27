package main

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"time"
)

const configPollInterval = 250 * time.Millisecond
const configRetryMax = 15 * time.Second

type configObservation struct {
	digest     [sha256.Size]byte
	helpers    [sha256.Size]byte
	unreadable bool
}

type configReloadSchedule struct {
	applied, previous configObservation
	failed            bool
	retryAt           time.Time
	delay             time.Duration
}

func (s *configReloadSchedule) ready(current configObservation, now time.Time, force bool) bool {
	stable := current == s.previous
	s.previous = current
	if !stable {
		s.retryAt, s.delay = time.Time{}, 0
	}
	return force || (stable && (current != s.applied || s.failed) && !now.Before(s.retryAt))
}

func (s *configReloadSchedule) finish(current configObservation, now time.Time, err error) {
	s.failed = err != nil
	if !s.failed {
		s.applied = current
		s.retryAt, s.delay = time.Time{}, 0
		return
	}
	s.delay = min(configRetryMax, max(configPollInterval*2, s.delay*2))
	s.retryAt = now.Add(s.delay)
}

// Poll the path since an atomic rename or symlink replacement can change its
// inode. Two equal observations debounce writes without tying reload to a
// platform-specific watcher or relying on timestamp granularity.
func (g *runningGateway) watchConfig(path string, initial []byte) {
	ticker := time.NewTicker(configPollInterval)
	defer ticker.Stop()
	applied := configObservation{digest: sha256.Sum256(initial), helpers: g.svc.Config().HelperDigest()}
	schedule := configReloadSchedule{applied: applied, previous: applied}
	for {
		force := false
		select {
		case <-g.doneCh:
			return
		case <-g.reloadCh:
			force = true
		case <-ticker.C:
		}
		if g.svc.IsLocked() {
			continue
		}
		raw, readErr := os.ReadFile(path)
		helpers, helperErr := g.svc.Config().ObserveHelpers(filepath.Dir(path))
		current := configObservation{digest: sha256.Sum256(raw), helpers: helpers, unreadable: readErr != nil || helperErr != nil}
		if schedule.ready(current, time.Now(), force) {
			err := g.svc.ReloadReadResult(raw, readErr)
			if err == nil {
				// The new YAML may name different files. Record exactly
				// the bytes the loader used, even if a file changed again.
				current.helpers = g.svc.Config().HelperDigest()
				current.unreadable = false
			}
			schedule.finish(current, time.Now(), err)
		}
	}
}
