package gwclient

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestHCloudProjectSelectionPrecedesAuthorization(t *testing.T) {
	projects := []HetznerProjectCapability{{Name: "staging"}, {Name: "prod"}}
	if _, err := matchHCloudProject("", nil, projects, time.Now()); !errors.Is(err, ErrHCloudUsage) || !strings.Contains(FormatClientError(err), "BX_HCLOUD_PROJECT") {
		t.Fatalf("ambiguous project: %v", err)
	}
	for _, test := range []struct {
		selected string
		projects []HetznerProjectCapability
	}{
		{"staging", projects}, {"", projects[:1]}, {"staging", nil},
	} {
		got, err := matchHCloudProject(test.selected, nil, test.projects, time.Now())
		if err != nil || got != "staging" {
			t.Fatalf("selection: %q, %v", got, err)
		}
	}
	if _, err := matchHCloudProject("prod/ignored", nil, projects, time.Now()); !errors.Is(err, ErrHCloudUsage) {
		t.Fatal(err)
	}
}
