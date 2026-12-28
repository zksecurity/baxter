package githubpolicy

import (
	"errors"
	"testing"
)

func TestWriteOptionAndTargetErrors(t *testing.T) {
	optionCases := []struct {
		name       string
		fn         func() error
		wantReason WriteOptionReason
		wantOption string
	}{
		{
			name:       "target_duplicate_delete",
			fn:         func() error { _, err := ParseContentsWriteTarget("acme/app@main delete delete"); return err },
			wantReason: WriteOptionDuplicate,
			wantOption: "delete",
		},
		{
			name:       "target_duplicate_update",
			fn:         func() error { _, err := ParseContentsWriteTarget("acme/app@tag:v1 update update"); return err },
			wantReason: WriteOptionDuplicate,
			wantOption: "update",
		},
		{
			name:       "target_update_on_branch",
			fn:         func() error { _, err := ParseContentsWriteTarget("acme/app@main update"); return err },
			wantReason: WriteOptionUnsupported,
			wantOption: "update",
		},
	}
	for _, tc := range optionCases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.fn()
			var optErr *WriteOptionError
			if !errors.As(err, &optErr) || !errors.Is(err, ErrInvalidWriteOption) {
				t.Fatalf("err = %v (%T), want *WriteOptionError", err, err)
			}
			if optErr.Reason != tc.wantReason || optErr.Option != tc.wantOption {
				t.Fatalf("WriteOptionError = {Reason:%q Option:%q}, want {Reason:%q Option:%q}",
					optErr.Reason, optErr.Option, tc.wantReason, tc.wantOption)
			}
		})
	}

	if _, err := ParseRepoTarget("acme/app.git"); !errors.Is(err, ErrInvalidTarget) {
		t.Fatalf("ParseRepoTarget(.git) = %v, want ErrInvalidTarget", err)
	}
	if _, _, _, _, err := ValidateListFilters("acme/app", ListFilters{State: "bogus"}, true); !errors.Is(err, ErrInvalidFilter) {
		t.Fatalf("ValidateListFilters(bogus) = %v, want ErrInvalidFilter", err)
	}
}
