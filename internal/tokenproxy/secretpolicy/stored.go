package secretpolicy

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/zksecurity/baxter/internal/agentpki"
	"github.com/zksecurity/baxter/internal/grants/grantval"
	"github.com/zksecurity/baxter/internal/termtext"
)

// PermTokenRedeem is the permission to receive the value of a secret stored
// with bx tokenize, through bx run. Its target is the bxref:stored/<id>
// reference.
const PermTokenRedeem = "token:redeem"

// Separate checks for storing a value, listing visible metadata and
// accessing an individual reference. Storing never grants access to it.
const PermTokenStore = "token:store"
const PermTokenList = "token:list"

const PermTokenDelete = "token:delete"

// IsStoredPermission reports whether permission targets a stored secret.
func IsStoredPermission(permission string) bool {
	return permission == PermTokenRedeem || permission == PermTokenDelete
}

const (
	// StoredIDHexLen is the width of a random id, as given out before v0.9.0.
	StoredIDHexLen = 32
	// MaxStoredNumber is the highest number issued in legacy references.
	MaxStoredNumber = 999_999_999
	// MaxStoredNameBytes caps the public part chosen by the agent.
	MaxStoredNameBytes = 32
	// MaxStoredPerIdentity caps the stored secrets one identity has stored
	// and not yet deleted.
	MaxStoredPerIdentity = 64
	// MaxStoredValueBytes caps each stored value (64 KiB).
	MaxStoredValueBytes = MaxRawValueBytes
	// MaxStoredDescriptionBytes caps a stored secret's description.
	MaxStoredDescriptionBytes = 200
)

// ErrInvalidStoredRef reports a stored secret reference or id that Baxter
// does not give out.
var ErrInvalidStoredRef = errors.New("invalid stored secret reference")

var storedName = regexp.MustCompile(`^[a-z][a-z0-9]*(-[a-z0-9]+)*$`)

// ValidateStoredName validates the public, agent-local name for a new
// credential. A leading letter keeps legacy numbered references disjoint.
func ValidateStoredName(name string) error {
	if len(name) > MaxStoredNameBytes || !storedName.MatchString(name) {
		return fmt.Errorf("name must start with a lowercase letter and contain at most %d characters (lowercase letters, digits and single hyphens between words)", MaxStoredNameBytes)
	}
	return nil
}

// StoredID returns a legacy numbered ID.
func StoredID(agent string, number uint32) string {
	return agent + "/" + strconv.FormatUint(uint64(number), 10)
}

// ParseStoredID reads <agent>/<name> after bxref:stored/. Number is nonzero
// only for legacy numbered IDs. Older random IDs have no agent or number.
func ParseStoredID(id string) (agent string, number uint32, err error) {
	agent, part, ok := strings.Cut(id, "/")
	if !ok {
		return "", 0, validateRandomID(id)
	}
	if _, _, err := agentpki.ValidateName(agent); err != nil {
		return "", 0, ErrInvalidStoredRef
	}
	if ValidateStoredName(part) == nil {
		return agent, 0, nil
	}
	n, err := strconv.ParseUint(part, 10, 32)
	if err != nil || n == 0 || n > MaxStoredNumber || StoredID(agent, uint32(n)) != id {
		return "", 0, ErrInvalidStoredRef
	}
	return agent, uint32(n), nil
}

// ValidateStoredID checks that id is the part of a reference after
// bxref:stored/.
func ValidateStoredID(id string) error {
	_, _, err := ParseStoredID(id)
	return err
}

func validateRandomID(id string) error {
	if len(id) != StoredIDHexLen {
		return ErrInvalidStoredRef
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return ErrInvalidStoredRef
		}
	}
	return nil
}

// ParseStoredRef returns the id of a full bxref:stored/<id> reference.
func ParseStoredRef(ref string) (string, error) {
	id, ok := strings.CutPrefix(ref, grantval.StoredRefPrefix)
	if !ok {
		return "", ErrInvalidStoredRef
	}
	if err := ValidateStoredID(id); err != nil {
		return "", err
	}
	return id, nil
}

// ParseStoredTarget parses the target of token:redeem or token:delete: the
// full bxref:stored/<id> reference, which is the
// only handle a stored secret has.
func ParseStoredTarget(permission, raw string) (grantval.Target, error) {
	id, err := ParseStoredRef(raw)
	if err != nil {
		return grantval.Target{}, fmt.Errorf("%s requires a bxref:stored/<id> reference", permission)
	}
	return grantval.Target{Kind: grantval.TargetStoredSecret, Secret: id}, nil
}

// StoredPair returns the pair of permission on the stored secret id.
func StoredPair(permission, id string) grantval.Pair {
	return grantval.Pair{Permission: permission, Target: grantval.Target{Kind: grantval.TargetStoredSecret, Secret: id}}
}

// DescriptionReason classifies why a stored secret's description was
// refused.
type DescriptionReason string

const (
	DescriptionTooLong      DescriptionReason = "too_long"
	DescriptionInvalidUTF8  DescriptionReason = "invalid_utf8"
	DescriptionNotPrintable DescriptionReason = "not_printable"
	DescriptionPadding      DescriptionReason = "padding"
)

// ErrInvalidDescription is unwrapped by every *DescriptionError.
var ErrInvalidDescription = errors.New("invalid stored secret description")

// DescriptionError describes a refused description without repeating it.
type DescriptionError struct {
	Reason DescriptionReason
}

func (e *DescriptionError) Error() string {
	switch e.Reason {
	case DescriptionTooLong:
		return fmt.Sprintf("the description exceeds %d bytes", MaxStoredDescriptionBytes)
	case DescriptionInvalidUTF8:
		return "the description must be valid UTF-8"
	case DescriptionPadding:
		return fmt.Sprintf("the description must not have leading/trailing spaces or runs of more than %d spaces", termtext.MaxIntentWhitespaceRun)
	default:
		return "the description may contain only printable characters and spaces"
	}
}

func (e *DescriptionError) Unwrap() error { return ErrInvalidDescription }

// ValidateDescription checks an agent-supplied description of a stored
// secret: at most MaxStoredDescriptionBytes of valid UTF-8, printable
// single-line characters and the ASCII space only (rejecting hidden, control,
// format, bidi, tag, unassigned, noncharacter, and Braille-blank runes as in
// intent text, as well as leading/trailing spaces or long whitespace runs).
// The empty description is valid. A description is never a handle and is never
// logged.
func ValidateDescription(s string) error {
	if len(s) > MaxStoredDescriptionBytes {
		return &DescriptionError{Reason: DescriptionTooLong}
	}
	if !utf8.ValidString(s) {
		return &DescriptionError{Reason: DescriptionInvalidUTF8}
	}
	if s == "" {
		return nil
	}
	if termtext.ContainsDisallowedIntentRune(s) {
		return &DescriptionError{Reason: DescriptionNotPrintable}
	}
	wsRun := 0
	for _, r := range s {
		if !unicode.IsPrint(r) || (unicode.IsSpace(r) && r != ' ') {
			return &DescriptionError{Reason: DescriptionNotPrintable}
		}
		if r == ' ' {
			wsRun++
			if wsRun > termtext.MaxIntentWhitespaceRun {
				return &DescriptionError{Reason: DescriptionPadding}
			}
		} else {
			wsRun = 0
		}
	}
	if strings.TrimSpace(s) != s {
		return &DescriptionError{Reason: DescriptionPadding}
	}
	return nil
}
