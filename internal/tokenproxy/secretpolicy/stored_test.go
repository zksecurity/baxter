package secretpolicy

import (
	"errors"
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/grants/grantval"
)

func TestValidateStoredID(t *testing.T) {
	hex32 := "0123456789abcdef0123456789abcdef"
	valid := []string{
		hex32,
		strings.Repeat("0", StoredIDHexLen),
		strings.Repeat("f", StoredIDHexLen),
		"brisk-otter/1",
		"brisk-otter-2/10",
		"brisk-otter/999999999",
		"brisk-otter/a",
		"great-prism/pg-username",
		"brisk-otter-2/v2-db",
		"brisk-otter/" + strings.Repeat("x", MaxStoredNameBytes),
	}
	for _, id := range valid {
		if err := ValidateStoredID(id); err != nil {
			t.Errorf("ValidateStoredID(%q) = %v, want nil", id, err)
		}
	}

	invalid := []string{
		"",
		hex32[:31],
		hex32 + "0",
		strings.ToUpper(hex32),
		strings.Repeat("g", StoredIDHexLen),
		"-" + hex32,
		"a-" + hex32,
		hex32 + "#gr_" + strings.Repeat("a", 64),
		hex32 + "/name/extra",
		"bxref:stored/" + hex32,
		"brisk-otter",
		"brisk-otter/",
		"/1",
		"brisk-otter/0",
		"brisk-otter/01",
		"brisk-otter/+1",
		"brisk-otter/-1",
		"brisk-otter/1_0",
		"brisk-otter/ 1",
		"brisk-otter/1 ",
		"brisk-otter/1\n",
		"brisk-otter/1/",
		"brisk-otter/1/2",
		"brisk-otter//1",
		"brisk-otter/a-",
		"brisk-otter/-a",
		"brisk-otter/ab--cd",
		"brisk-otter/a/b",
		"brisk-otter/../name",
		"brisk-otter/1a",
		"brisk-otter/x_y",
		"brisk-otter/a\n",
		"brisk-otter/db-Pass",
		"brisk-otter/café",
		"brisk-otter/" + strings.Repeat("x", MaxStoredNameBytes+1),
		"brisk-otter/1000000000",
		"brisk-otter/4294967297",
		"brisk-otter/99999999999999999999999",
		"Brisk-otter/1",
		"brisk_otter/1",
		"brisk-otter-/1",
		"brisk-otter-1/1",  // the first agent has no suffix
		"brisk-otter-02/1", // no leading zero there either
		"../1",
		strings.Repeat("a", 41) + "/1",
	}
	for _, id := range invalid {
		if err := ValidateStoredID(id); !errors.Is(err, ErrInvalidStoredRef) {
			t.Errorf("ValidateStoredID(%q) = %v, want ErrInvalidStoredRef", id, err)
		}
	}
}

func TestStoredIDParts(t *testing.T) {
	for id, want := range map[string]struct {
		agent  string
		number uint32
	}{
		"great-prism/pg-username":          {"great-prism", 0},
		"brisk-otter-2/17":                 {"brisk-otter-2", 17},
		"0123456789abcdef0123456789abcdef": {},
	} {
		agent, number, err := ParseStoredID(id)
		if err != nil || agent != want.agent || number != want.number {
			t.Errorf("ParseStoredID(%q) = %q, %d, %v", id, agent, number, err)
		}
	}
	if got := StoredID("brisk-otter", 3); got != "brisk-otter/3" {
		t.Errorf("StoredID = %q", got)
	}
	target, err := ParseStoredTarget(PermTokenRedeem, "bxref:stored/brisk-otter/3")
	if err != nil || target.Secret != "brisk-otter/3" || target.String() != "bxref:stored/brisk-otter/3" {
		t.Errorf("target = %+v, %v", target, err)
	}
}

func TestParseStoredTarget(t *testing.T) {
	hex32 := "0123456789abcdef0123456789abcdef"
	for _, perm := range []string{PermTokenRedeem, PermTokenDelete} {
		target, err := ParseStoredTarget(perm, "bxref:stored/"+hex32)
		if err != nil || target.Kind != grantval.TargetStoredSecret || target.Secret != hex32 ||
			target.String() != "bxref:stored/"+hex32 {
			t.Fatalf("ParseStoredTarget(%s) = %+v, %v", perm, target, err)
		}
		// The reference is the only handle: a bare id, another kind of
		// reference or a name is refused.
		for _, bad := range []string{hex32, "bxref:own/" + hex32, "bxref:raw/" + hex32, "bxref:stored/" + hex32 + "x", "deploy-key", ""} {
			if _, err := ParseStoredTarget(perm, bad); err == nil {
				t.Errorf("ParseStoredTarget(%s, %q) succeeded", perm, bad)
			}
		}
	}
	if got := StoredPair(PermTokenDelete, hex32).String(); got != "token:delete bxref:stored/"+hex32 {
		t.Fatalf("StoredPair = %q", got)
	}
}

func TestValidateDescription(t *testing.T) {
	for _, ok := range []string{
		"",
		"Production database password",
		"API key for search (rotated 2026-12)",
		"Schlüssel für λ-Dienst 日本",
		strings.Repeat("a", MaxStoredDescriptionBytes),
	} {
		if err := ValidateDescription(ok); err != nil {
			t.Errorf("ValidateDescription(%q) = %v", ok, err)
		}
	}
	for _, tc := range []struct {
		in     string
		reason DescriptionReason
	}{
		{strings.Repeat("a", MaxStoredDescriptionBytes+1), DescriptionTooLong},
		{strings.Repeat("é", MaxStoredDescriptionBytes/2+1), DescriptionTooLong},
		{"bad\xffutf8", DescriptionInvalidUTF8},
		{"line\nbreak", DescriptionNotPrintable},
		{"tab\there", DescriptionNotPrintable},
		{"escape \x1b[31mred", DescriptionNotPrintable},
		{"bidi \u202e override", DescriptionNotPrintable},
		{"zero\u200bwidth", DescriptionNotPrintable},
		{"nbsp\u00a0space", DescriptionNotPrintable},
		{"private \ue000 use", DescriptionNotPrintable},
		{"nul\x00", DescriptionNotPrintable},
		{"braille\u2800blank", DescriptionNotPrintable},
		{"tag" + string(rune(0xE0041)) + "hidden", DescriptionNotPrintable},
		{"var\ufe0fselector", DescriptionNotPrintable},
		{"nonchar\ufdd0end", DescriptionNotPrintable},
		{" leading space", DescriptionPadding},
		{"trailing space ", DescriptionPadding},
		{"a" + strings.Repeat(" ", 65) + "b", DescriptionPadding},
	} {
		err := ValidateDescription(tc.in)
		var de *DescriptionError
		if !errors.As(err, &de) || de.Reason != tc.reason || !errors.Is(err, ErrInvalidDescription) {
			t.Errorf("ValidateDescription(%q) = %v, want %s", tc.in, err, tc.reason)
			continue
		}
		if strings.Contains(err.Error(), tc.in) {
			t.Errorf("the error repeats the description: %v", err)
		}
	}
}
