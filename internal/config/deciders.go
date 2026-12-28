package config

import (
	"cmp"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/zksecurity/baxter/internal/config/cfgval"
	"github.com/zksecurity/baxter/internal/grants/grantval"
	"github.com/zksecurity/baxter/internal/secret"
)

// AutoFallback identifies what happens when an automatic decider does not
// approve a request.
type AutoFallback string

// SlowCheckMode selects which requests a decider's slow check decides.
type SlowCheckMode string

const (
	// DeciderCredentialName names the decider's API key among the
	// configured credentials and in usage records.
	DeciderCredentialName = "decider"

	// DefaultDeciderFastCheckModel and DefaultDeciderSlowCheckModel are the
	// models the default thresholds and prompts were tuned for.
	DefaultDeciderFastCheckModel = "gpt-6-luna"
	DefaultDeciderSlowCheckModel = "gpt-6-luna"

	// DefaultOpenAIEndpoint is the fast check's endpoint when endpoint: is omitted.
	DefaultOpenAIEndpoint = "https://api.openai.com/v1/decisions"
	// DefaultOpenAISlowCheckEndpoint is the slow check's endpoint when
	// slow-check.endpoint: is omitted.
	DefaultOpenAISlowCheckEndpoint = "https://api.openai.com/v1/responses"

	// DefaultDeciderSmallConfidence, DefaultDeciderOtherConfidence and
	// DefaultDeciderUnverifiedConfidence are the confidences at which the fast
	// check approves on its own, by the tier Baxter puts a request in: a read
	// or small write on targets the task names, any other operation on
	// targets the task names, and a request one of Baxter's checks raised a
	// doubt about.
	DefaultDeciderSmallConfidence      = 0.0
	DefaultDeciderOtherConfidence      = 0.4
	DefaultDeciderUnverifiedConfidence = 0.8
	// DefaultDeciderDenyConfidence is the confidence at which a "deny" from
	// the fast check refuses a request without asking the slow check.
	DefaultDeciderDenyConfidence = 0.6
	// DefaultDeciderInjectionThreshold is the probability of the fast check's
	// injection question at which a request is refused and logged.
	DefaultDeciderInjectionThreshold = 0.5
	// SlowCheckNever leaves the decision to the fast check: it approves at
	// the confidence of the request's tier and refuses everything else.
	SlowCheckNever SlowCheckMode = "never"
	// SlowCheckUnsure asks the slow check about the requests the fast
	// check neither approved nor confidently refused.
	SlowCheckUnsure SlowCheckMode = "unsure"
	// SlowCheckAlways asks the slow check about every request the fast
	// check did not refuse. The fast check never approves on its own.
	SlowCheckAlways SlowCheckMode = "always"

	// DefaultDeciderSlowCheckEffort is the reasoning effort of the slow check.
	DefaultDeciderSlowCheckEffort = "medium"

	// DefaultDeciderTimeout is the per-call HTTP timeout when timeout: is unset.
	DefaultDeciderTimeout = 30 * time.Second
	// MaxDeciderTimeout bounds a configured decider HTTP timeout.
	MaxDeciderTimeout = 120 * time.Second

	// DefaultDeciderMaxCallsPerMinute is the default per-intent decider call
	// rate limit when max-calls-per-minute: is omitted.
	DefaultDeciderMaxCallsPerMinute = 20
	// MaxDeciderCallsPerMinute bounds a configured per-intent decider rate limit.
	MaxDeciderCallsPerMinute = 1000

	// DeciderCacheIntent keeps cached approval/denial decisions for the
	// lifetime of the approved intent (the default when unset).
	DeciderCacheIntent = "intent"
	// MaxDeciderCacheTTL bounds an explicit duration on approval-cache or
	// denial-cache.
	MaxDeciderCacheTTL = 365 * 24 * time.Hour

	// AutoFallbackEscalate escalates non-approved auto decisions to human
	// approval when a human approver is configured for the rule.
	AutoFallbackEscalate AutoFallback = "escalate"
	// AutoFallbackRefuse refuses the request immediately when an auto
	// decision does not approve.
	AutoFallbackRefuse AutoFallback = "refuse"

	maxDeciderModelLength  = 128
	maxDeciderAcceptModels = 32
	// maxDeciderPromptBytes bounds each overridden prompt text.
	maxDeciderPromptBytes = 16 << 10
	maxDeciderEffortBytes = 16
)

// DeciderCacheTTL configures how long cached approval or denial decisions live
// under an intent: either for the intent's lifetime ("intent", the default) or
// for an explicit positive duration up to MaxDeciderCacheTTL.
type DeciderCacheTTL struct {
	IntentLifetime bool
	Duration       time.Duration
}

// String returns "intent" or the configured duration string.
func (c DeciderCacheTTL) String() string {
	if c.IntentLifetime {
		return DeciderCacheIntent
	}
	return c.Duration.String()
}

// UnmarshalYAML parses "intent" or a duration scalar (e.g. "30s", "10m", "2h").
func (c *DeciderCacheTTL) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind != yaml.ScalarNode || value.Tag == "!!null" {
		return cfgval.Check("invalid decider cache TTL", fmt.Errorf("%w: cache TTL must be %q or a duration string", ErrInvalidDecider, DeciderCacheIntent))
	}
	raw := strings.TrimSpace(value.Value)
	if raw == "" {
		return cfgval.Check("invalid decider cache TTL", fmt.Errorf("%w: cache TTL must be %q or a duration string", ErrInvalidDecider, DeciderCacheIntent))
	}
	if raw == DeciderCacheIntent {
		*c = DeciderCacheTTL{IntentLifetime: true}
		return nil
	}
	var d Duration
	if err := d.UnmarshalYAML(value); err != nil {
		return cfgval.Check("invalid decider cache TTL", fmt.Errorf("%w: %v", ErrInvalidDecider, err))
	}
	*c = DeciderCacheTTL{Duration: d.Std()}
	return nil
}

// DeciderConfig configures the automatic decider under top-level `decider:`.
// It asks an OpenAI model. The fast check asks a small model two questions in one call:
// whether the approved intent covers the request, and whether the request
// tries to steer the decision. By default it decides alone. The slow check
// is an optional second opinion from the model with reasoning, for the
// requests the fast check is unsure about or for all of them.
type DeciderConfig struct {
	AcceptModels      []string          `yaml:"accept-models,omitempty"`
	APIKey            secret.String     `yaml:"api-key"`
	Timeout           *Duration         `yaml:"timeout,omitempty"`
	MaxCallsPerMinute *int              `yaml:"max-calls-per-minute,omitempty"`
	ApprovalCache     *DeciderCacheTTL  `yaml:"approval-cache,omitempty"`
	DenialCache       *DeciderCacheTTL  `yaml:"denial-cache,omitempty"`
	FastCheck         *DeciderFastCheck `yaml:"fast-check,omitempty"`
	SlowCheck         *DeciderSlowCheck `yaml:"slow-check,omitempty"`
	Policy            *DeciderPolicy    `yaml:"policy,omitempty"`
}

// DeciderFastCheck overrides the defaults of a decider's fast check.
type DeciderFastCheck struct {
	// Model is the model asked through the Decisions API.
	Model string `yaml:"model,omitempty"`
	// Endpoint is the Decisions API endpoint.
	Endpoint string `yaml:"endpoint,omitempty"`
	// ApproveConfidence is the confidence the fast check needs to approve
	// on its own, per tier.
	ApproveConfidence *DeciderApproveConfidence `yaml:"approve-confidence,omitempty"`
	// DenyConfidence is the confidence in (0, 1] at which a "deny" refuses
	// the request without asking the slow check.
	DenyConfidence *float64 `yaml:"deny-confidence,omitempty"`
	// InjectionThreshold is the probability in (0, 1] of the injection
	// question at which the request is refused and logged as a warning.
	InjectionThreshold *float64 `yaml:"injection-threshold,omitempty"`
	// Instructions replaces the instructions of the decision question.
	Instructions string `yaml:"instructions,omitempty"`
	// InjectionInstructions replaces the instructions of the injection question.
	InjectionInstructions string `yaml:"injection-instructions,omitempty"`
}

// DeciderApproveConfidence holds the confidence in [0, 1] at which the fast
// check approves on its own, per tier. Confidence is the probability of
// "approve" minus the probability of "deny", so 0 approves whenever the
// model leans to approve.
type DeciderApproveConfidence struct {
	// Small applies to reads and small writes (comments, opening an issue
	// or pull request, editing a pull request's title or body, rerunning CI)
	// on targets the intent names.
	Small *float64 `yaml:"small,omitempty"`
	// Other applies to every other operation on targets the intent names.
	Other *float64 `yaml:"other,omitempty"`
	// Unverified applies when one of Baxter's checks raised a doubt: a name
	// the intent does not contain, or one that can be confused with another.
	Unverified *float64 `yaml:"unverified,omitempty"`
}

// AutoMethod is how requests of a rule are decided under an intent. The names are those of the
// rules in a Datalog policy.
type AutoMethod string

const (
	// AutoMethodDecide asks a model about each request. It is the default.
	AutoMethodDecide AutoMethod = "decide"
	// AutoMethodAuto lets a model write a Datalog policy for the intent, which then decides.
	AutoMethodAuto AutoMethod = "auto"
)

// DeciderPolicy overrides the defaults of the model that writes policies, for rules with
// decider-method: auto.
type DeciderPolicy struct {
	// Endpoint is the Responses API endpoint.
	Endpoint string `yaml:"endpoint,omitempty"`
	Model    string `yaml:"model,omitempty"`
	Effort   string `yaml:"effort,omitempty"`
}

// EffectivePolicy returns the settings of the model that writes policies.
func (d DeciderConfig) EffectivePolicy() DeciderPolicy {
	p := DeciderPolicy{Endpoint: DefaultOpenAISlowCheckEndpoint, Model: DefaultDeciderSlowCheckModel, Effort: DefaultDeciderPolicyEffort}
	if d.Policy != nil {
		p.Endpoint, p.Model, p.Effort = cmp.Or(d.Policy.Endpoint, p.Endpoint), cmp.Or(d.Policy.Model, p.Model), cmp.Or(d.Policy.Effort, p.Effort)
	}
	return p
}

// DefaultDeciderPolicyEffort was the best on the test cases, see
// internal/credservice/decider_live_datalog_test.go.
const DefaultDeciderPolicyEffort = "low"

// DeciderSlowCheck overrides the defaults of a decider's slow check, which is
// off unless When says otherwise.
type DeciderSlowCheck struct {
	// When selects the requests the slow check decides: never (the
	// default), unsure or always.
	When SlowCheckMode `yaml:"when,omitempty"`
	// Endpoint is the Responses API endpoint.
	Endpoint string `yaml:"endpoint,omitempty"`
	// Model is the model asked through the Responses API. Answers are
	// matched against it and the decider's accept-models.
	Model string `yaml:"model,omitempty"`
	// Effort is the reasoning effort passed to the model.
	Effort string `yaml:"effort,omitempty"`
	// Prompt replaces the rules the model is given. Baxter appends the
	// request and the answer format.
	Prompt string `yaml:"prompt,omitempty"`
}

// EffectiveFastCheckModel returns fast-check.model or its default.
func (d DeciderConfig) EffectiveFastCheckModel() string {
	if d.FastCheck != nil && d.FastCheck.Model != "" {
		return d.FastCheck.Model
	}
	return DefaultDeciderFastCheckModel
}

// EffectiveFastCheckEndpoint returns fast-check.endpoint or its default.
func (d DeciderConfig) EffectiveFastCheckEndpoint() string {
	if d.FastCheck != nil && d.FastCheck.Endpoint != "" {
		return d.FastCheck.Endpoint
	}
	return DefaultOpenAIEndpoint
}

// EffectiveApproveConfidence returns the confidence at which the fast check
// approves on its own in each tier, with defaults filled in.
func (d DeciderConfig) EffectiveApproveConfidence() (small, other, unverified float64) {
	small, other, unverified = DefaultDeciderSmallConfidence, DefaultDeciderOtherConfidence, DefaultDeciderUnverifiedConfidence
	if d.FastCheck == nil || d.FastCheck.ApproveConfidence == nil {
		return small, other, unverified
	}
	a := d.FastCheck.ApproveConfidence
	if a.Small != nil {
		small = *a.Small
	}
	if a.Other != nil {
		other = *a.Other
	}
	if a.Unverified != nil {
		unverified = *a.Unverified
	}
	return small, other, unverified
}

// EffectiveDenyConfidence returns fast-check.deny-confidence or its default.
func (d DeciderConfig) EffectiveDenyConfidence() float64 {
	if d.FastCheck != nil && d.FastCheck.DenyConfidence != nil {
		return *d.FastCheck.DenyConfidence
	}
	return DefaultDeciderDenyConfidence
}

// EffectiveInjectionThreshold returns fast-check.injection-threshold or its default.
func (d DeciderConfig) EffectiveInjectionThreshold() float64 {
	if d.FastCheck != nil && d.FastCheck.InjectionThreshold != nil {
		return *d.FastCheck.InjectionThreshold
	}
	return DefaultDeciderInjectionThreshold
}

// EffectiveSlowCheckMode returns slow-check.when or SlowCheckNever.
func (d DeciderConfig) EffectiveSlowCheckMode() SlowCheckMode {
	if d.SlowCheck != nil && d.SlowCheck.When != "" {
		return d.SlowCheck.When
	}
	return SlowCheckNever
}

// EffectiveSlowCheckEndpoint returns the slow check's endpoint.
func (d DeciderConfig) EffectiveSlowCheckEndpoint() string {
	if d.SlowCheck != nil && d.SlowCheck.Endpoint != "" {
		return d.SlowCheck.Endpoint
	}
	return DefaultOpenAISlowCheckEndpoint
}

// EffectiveSlowCheckModel returns slow-check.model or its default. The slow
// check has a default of its own: it does not follow fast-check.model.
func (d DeciderConfig) EffectiveSlowCheckModel() string {
	if d.SlowCheck != nil && d.SlowCheck.Model != "" {
		return d.SlowCheck.Model
	}
	return DefaultDeciderSlowCheckModel
}

// EffectiveSlowCheckEffort returns slow-check.effort or its default.
func (d DeciderConfig) EffectiveSlowCheckEffort() string {
	if d.SlowCheck != nil && d.SlowCheck.Effort != "" {
		return d.SlowCheck.Effort
	}
	return DefaultDeciderSlowCheckEffort
}

// exactFloat renders v so that two different values never render the same.
func exactFloat(v float64) string {
	return strconv.FormatFloat(v, 'g', -1, 64)
}

// checksFingerprint is a canonical rendering of everything that shapes a
// decision besides the model: which checks run, their thresholds and any
// overridden prompt. Decisions cached under one value are not reused under
// another.
func (d DeciderConfig) checksFingerprint() string {
	var instructions, injection, prompt string
	if d.FastCheck != nil {
		instructions, injection = d.FastCheck.Instructions, d.FastCheck.InjectionInstructions
	}
	if d.SlowCheck != nil {
		prompt = d.SlowCheck.Prompt
	}
	texts := sha256.Sum256([]byte(fmt.Sprintf("%q|%q|%q", instructions, injection, prompt)))
	small, other, unverified := d.EffectiveApproveConfidence()
	return fmt.Sprintf("%s|%s|%s|%s|%s|%q|%q|%q|%q|%x",
		exactFloat(small), exactFloat(other), exactFloat(unverified), exactFloat(d.EffectiveDenyConfidence()), exactFloat(d.EffectiveInjectionThreshold()), d.EffectiveSlowCheckMode(),
		d.EffectiveSlowCheckEndpoint(), d.EffectiveSlowCheckModel(), d.EffectiveSlowCheckEffort(), texts)
}

// EffectiveTimeout returns the configured timeout or DefaultDeciderTimeout.
func (d DeciderConfig) EffectiveTimeout() time.Duration {
	if d.Timeout != nil {
		return d.Timeout.Std()
	}
	return DefaultDeciderTimeout
}

// EffectiveMaxCallsPerMinute returns the configured per-intent call limit per
// minute or DefaultDeciderMaxCallsPerMinute.
func (d DeciderConfig) EffectiveMaxCallsPerMinute() int {
	if d.MaxCallsPerMinute != nil {
		return *d.MaxCallsPerMinute
	}
	return DefaultDeciderMaxCallsPerMinute
}

// EffectiveApprovalCache returns the configured approval cache TTL or intent
// lifetime by default.
func (d DeciderConfig) EffectiveApprovalCache() DeciderCacheTTL {
	if d.ApprovalCache != nil {
		return *d.ApprovalCache
	}
	return DeciderCacheTTL{IntentLifetime: true}
}

// EffectiveDenialCache returns the configured denial cache TTL or intent
// lifetime by default.
func (d DeciderConfig) EffectiveDenialCache() DeciderCacheTTL {
	if d.DenialCache != nil {
		return *d.DenialCache
	}
	return DeciderCacheTTL{IntentLifetime: true}
}

// EqualConfig reports whether two DeciderConfigs have identical effective settings.
func (d DeciderConfig) EqualConfig(other DeciderConfig) bool {
	return d.EffectiveFastCheckEndpoint() == other.EffectiveFastCheckEndpoint() &&
		d.checksFingerprint() == other.checksFingerprint() &&
		d.EffectiveFastCheckModel() == other.EffectiveFastCheckModel() &&
		slices.Equal(d.AcceptModels, other.AcceptModels) &&
		d.APIKey.Equal(other.APIKey) &&
		d.EffectiveTimeout() == other.EffectiveTimeout() &&
		d.EffectiveMaxCallsPerMinute() == other.EffectiveMaxCallsPerMinute() &&
		d.EffectiveApprovalCache() == other.EffectiveApprovalCache() &&
		d.EffectiveDenialCache() == other.EffectiveDenialCache()
}

// DeciderReason classifies why the `decider:` section failed validation.
type DeciderReason string

const (
	DeciderInvalidEndpoint      DeciderReason = "invalid_endpoint"
	DeciderInvalidModel         DeciderReason = "invalid_model"
	DeciderInvalidAcceptModels  DeciderReason = "invalid_accept_models"
	DeciderMissingAPIKey        DeciderReason = "missing_api_key"
	DeciderInvalidTimeout       DeciderReason = "invalid_timeout"
	DeciderInvalidRateLimit     DeciderReason = "invalid_rate_limit"
	DeciderInvalidApprovalCache DeciderReason = "invalid_approval_cache"
	DeciderInvalidDenialCache   DeciderReason = "invalid_denial_cache"
	DeciderInvalidThreshold     DeciderReason = "invalid_threshold"
	// DeciderInvalidApproveConfidence differs from DeciderInvalidThreshold in
	// allowing 0.
	DeciderInvalidApproveConfidence DeciderReason = "invalid_approve_confidence"
	DeciderInvalidPrompt            DeciderReason = "invalid_prompt"
	DeciderInvalidEffort            DeciderReason = "invalid_effort"
	DeciderInvalidSlowCheckMode     DeciderReason = "invalid_slow_check_mode"
)

// ErrInvalidDecider is unwrapped by all *DeciderError failures.
var ErrInvalidDecider = errors.New("invalid decider configuration")

// DeciderError describes a typed `decider:` configuration validation failure.
type DeciderError struct {
	Reason DeciderReason
	// Field is the offending key below decider:, for the reasons that
	// several keys share.
	Field string
}

func (e *DeciderError) Error() string {
	switch e.Reason {
	case DeciderInvalidEndpoint:
		return fmt.Sprintf("config: decider.%s must be an https:// URL without userinfo, query, or fragment", e.Field)
	case DeciderInvalidThreshold:
		return fmt.Sprintf("config: decider.%s must be > 0 and <= 1", e.Field)
	case DeciderInvalidApproveConfidence:
		return fmt.Sprintf("config: decider.%s must be >= 0 and <= 1", e.Field)
	case DeciderInvalidPrompt:
		return fmt.Sprintf("config: decider.%s must be non-empty plain text without control characters, at most %d bytes", e.Field, maxDeciderPromptBytes)
	case DeciderInvalidSlowCheckMode:
		return fmt.Sprintf("config: decider.slow-check.when must be %q, %q or %q", SlowCheckNever, SlowCheckUnsure, SlowCheckAlways)
	case DeciderInvalidEffort:
		return fmt.Sprintf("config: decider.%s must be one lowercase word, at most %d bytes", cmp.Or(e.Field, "slow-check.effort"), maxDeciderEffortBytes)
	case DeciderInvalidModel:
		return fmt.Sprintf("config: decider.%s must be a single line of plain text, at most %d bytes", e.Field, maxDeciderModelLength)
	case DeciderInvalidAcceptModels:
		return fmt.Sprintf("config: decider.accept-models entries must be unique single-line model names (at most %d entries, %d bytes each)", maxDeciderAcceptModels, maxDeciderModelLength)
	case DeciderMissingAPIKey:
		return "config: decider.api-key is required"
	case DeciderInvalidTimeout:
		return fmt.Sprintf("config: decider.timeout must be > 0 and <= %s", MaxDeciderTimeout)
	case DeciderInvalidRateLimit:
		return fmt.Sprintf("config: decider.max-calls-per-minute must be > 0 and <= %d", MaxDeciderCallsPerMinute)
	case DeciderInvalidApprovalCache:
		return fmt.Sprintf("config: decider.approval-cache must be %q or a duration > 0 and <= %s", DeciderCacheIntent, MaxDeciderCacheTTL)
	case DeciderInvalidDenialCache:
		return fmt.Sprintf("config: decider.denial-cache must be %q or a duration > 0 and <= %s", DeciderCacheIntent, MaxDeciderCacheTTL)
	default:
		return ErrInvalidDecider.Error()
	}
}

func (e *DeciderError) Unwrap() error { return ErrInvalidDecider }

func validateDeciderEndpoint(raw string) bool {
	if !utf8.ValidString(raw) || raw != strings.TrimSpace(raw) || grantval.ContainsDisallowedRune(raw) {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	return u.Scheme == "https" && u.Host != "" && u.User == nil && u.RawQuery == "" && u.Fragment == ""
}

// validDeciderModel reports whether model is a non-empty single line of
// plain text of bounded size.
func validDeciderModel(model string) bool {
	return model != "" && model == strings.TrimSpace(model) && len(model) <= maxDeciderModelLength && !grantval.ContainsDisallowedRune(model)
}

func validDeciderEffort(effort string) bool {
	if effort == "" || len(effort) > maxDeciderEffortBytes {
		return false
	}
	for i := 0; i < len(effort); i++ {
		if effort[i] < 'a' || effort[i] > 'z' {
			return false
		}
	}
	return true
}
