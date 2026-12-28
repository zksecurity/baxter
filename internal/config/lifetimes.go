package config

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/zksecurity/baxter/internal/config/cfgval"
	"github.com/zksecurity/baxter/internal/grants/grantval"
)

// Lifetime is a grant lifetime in the config: a Go duration ("30m", "12h")
// or days ("7d"), positive and at most 365d.
type Lifetime time.Duration

// ErrInvalidLifetime reports a lifetime value that is not a positive
// duration of at most 365d.
var ErrInvalidLifetime = errors.New("config: a lifetime must be a positive duration of at most 365d, such as 30m, 12h or 7d")

func (l *Lifetime) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind != yaml.ScalarNode || value.ShortTag() != "!!str" {
		return cfgval.Check(ErrInvalidLifetime.Error(), ErrInvalidLifetime)
	}
	d, ok := grantval.ParseLifetime(strings.TrimSpace(value.Value))
	if !ok {
		return cfgval.Check(ErrInvalidLifetime.Error(), ErrInvalidLifetime)
	}
	*l = Lifetime(d)
	return nil
}

// Std returns l as a time.Duration; zero for a nil l.
func (l *Lifetime) Std() time.Duration {
	if l == nil {
		return 0
	}
	return time.Duration(*l)
}

// LifetimeBounds is an idle timeout and a maximum lifetime for grants. The
// same keys are set Baxter-wide (lifetimes) and per access entry
// (access.<group>.lifetimes), where they override Baxter-wide values
// for the pairs the entry's rules cover.
type LifetimeBounds struct {
	// Idle is the idle timeout: a grant ends after this long without
	// admitted use, and each use restarts it. Unset everywhere (only Max
	// applies), a grant is fixed and ends Max after approval.
	Idle *Lifetime `yaml:"idle,omitempty"`
	// Max is the maximum lifetime: an absolute ceiling measured from
	// approval, however the grant is used. Requests for a longer lifetime
	// or `never` are refused. Unset means only the 365d limit.
	Max *Lifetime `yaml:"max,omitempty"`
}

// LifetimesReason classifies why a lifetimes block failed validation.
type LifetimesReason string

const (
	LifetimesMissingIdleOrMax    LifetimesReason = "missing_idle_or_max"
	LifetimesIdleExceedsMax      LifetimesReason = "idle_exceeds_max"
	LifetimesUnknownField        LifetimesReason = "unknown_field"
	LifetimesDuplicateField      LifetimesReason = "duplicate_field"
	LifetimesInvalidValue        LifetimesReason = "invalid_value"
	LifetimesInvalidType         LifetimesReason = "invalid_type"
	LifetimesOnBuiltinPermission LifetimesReason = "builtin_permission"
)

// ErrInvalidLifetimes is unwrapped by every *LifetimesError.
var ErrInvalidLifetimes = errors.New("invalid lifetimes")

// LifetimesError describes a typed validation failure of a lifetimes block.
// Path is "lifetimes" or "access.<group>.lifetimes"; Field names the key
// for an unknown, duplicate or invalid field.
type LifetimesError struct {
	Reason LifetimesReason
	Path   string
	Field  string
}

func (e *LifetimesError) Error() string {
	switch e.Reason {
	case LifetimesMissingIdleOrMax:
		return fmt.Sprintf("config: %s needs idle (idle timeout), max (maximum lifetime) or both", e.Path)
	case LifetimesIdleExceedsMax:
		return fmt.Sprintf("config: %s.idle (idle timeout) must not exceed %s.max (maximum lifetime)", e.Path, e.Path)
	case LifetimesUnknownField:
		return fmt.Sprintf("config: unknown field %q in %s (allowed: idle, max)", e.Field, e.Path)
	case LifetimesDuplicateField:
		return fmt.Sprintf("config: duplicate field %q in %s", e.Field, e.Path)
	case LifetimesInvalidValue:
		return fmt.Sprintf("config: %s.%s must be a positive duration of at most 365d, such as 30m, 12h or 7d", e.Path, e.Field)
	case LifetimesInvalidType:
		return fmt.Sprintf("config: %s must be a mapping with idle and max", e.Path)
	case LifetimesOnBuiltinPermission:
		return fmt.Sprintf("config: %s cannot be set for a built-in Baxter permission", e.Path)
	default:
		return ErrInvalidLifetimes.Error()
	}
}

func (e *LifetimesError) Unwrap() error { return ErrInvalidLifetimes }

func (b LifetimeBounds) validate(path string) error {
	if b.Idle != nil && b.Max != nil && b.Idle.Std() > b.Max.Std() {
		return &LifetimesError{Reason: LifetimesIdleExceedsMax, Path: path}
	}
	return nil
}

// GrantLifetime is the effective idle timeout and maximum lifetime of a
// grant for one pair. Idle is zero for a fixed grant (only Max applies);
// Max is zero when no maximum applies but the 365d limit. Idle is below a
// nonzero Max: an idle timeout as long as the maximum could never end a
// grant before it, so such a grant is fixed.
type GrantLifetime struct {
	Idle time.Duration
	Max  time.Duration
}

// HasMax reports whether a maximum below the 365d limit applies.
func (g GrantLifetime) HasMax() bool { return g.Max > 0 }

// Admits reports whether a grant of duration d (zero for never) is within
// the maximum.
func (g GrantLifetime) Admits(d time.Duration) bool {
	return !g.HasMax() || d > 0 && d <= g.Max
}

// Default returns the duration and refresh setting of a grant requested
// without --lifetime or --refresh: the idle timeout, restarted by each use,
// or without one a fixed grant for the maximum lifetime.
func (g GrantLifetime) Default() (d time.Duration, refresh bool) {
	if g.Idle > 0 {
		return g.Idle, true
	}
	return g.Max, false
}

// looser reports whether g is a looser choice than than: a larger maximum
// (none counts as the largest), or the same maximum with a longer idle
// timeout (none, a fixed grant for the maximum, counts as the longest).

func (c *Config) GatewayLifetime() GrantLifetime {
	lt := GrantLifetime{Idle: c.Lifetimes.Idle.Std(), Max: c.Lifetimes.Max.Std()}
	if lt.HasMax() && lt.Idle >= lt.Max {
		lt.Idle = 0
	}
	return lt
}

func (c *Config) GrantLifetime(_ ApprovalPair) GrantLifetime { return c.GatewayLifetime() }
func (c *Config) IntentLifetime(_ string) GrantLifetime      { return c.GatewayLifetime() }

func decodeRuleLifetimes(node *yaml.Node, path string) (LifetimeBounds, error) {
	var b LifetimeBounds
	if node.Kind != yaml.MappingNode {
		return b, &LifetimesError{Reason: LifetimesInvalidType, Path: path}
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		field, value := node.Content[i].Value, node.Content[i+1]
		var dst **Lifetime
		switch field {
		case "idle":
			dst = &b.Idle
		case "max":
			dst = &b.Max
		default:
			return b, &LifetimesError{Reason: LifetimesUnknownField, Path: path, Field: field}
		}
		if *dst != nil {
			return b, &LifetimesError{Reason: LifetimesDuplicateField, Path: path, Field: field}
		}
		var l Lifetime
		if err := l.UnmarshalYAML(value); err != nil {
			return b, &LifetimesError{Reason: LifetimesInvalidValue, Path: path, Field: field}
		}
		*dst = &l
	}
	return b, nil
}

// validate checks that an idle timeout set alongside a maximum lifetime
// does not exceed it. Values are range-checked when decoded.
