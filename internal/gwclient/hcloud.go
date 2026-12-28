package gwclient

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/zksecurity/baxter/internal/bearer"
	"github.com/zksecurity/baxter/internal/hcloudproxy/hetznerpolicy"
	"github.com/zksecurity/baxter/internal/localproxy"
	"github.com/zksecurity/baxter/internal/secret"
)

const (
	EnvHCloudProject = "BX_HCLOUD_PROJECT"
)

var (
	ErrHCloudUsage   = errors.New("invalid Hetzner selection")
	ErrHCloudGrant   = errors.New("no matching Hetzner grant")
	ErrHCloudOffline = errors.New("could not load Hetzner settings from Baxter; enroll with \"bx init\"")
)

// HCloudLocalCommand recognizes exact top-level local hcloud invocations that
// never require Baxter credentials. It never rewrites arguments.
func HCloudLocalCommand(args []string) bool {
	if len(args) == 0 {
		return true
	}
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		return true
	}
	switch args[0] {
	case "version", "help", "completion", "context", "config":
		return true
	}
	return false
}

func validateHCloudProject(project string) error {
	if !hetznerpolicy.ValidHetznerProjectName(project) {
		return safeSentinel(ErrHCloudUsage, ": use a project name of 1–63 lowercase letters, digits, dots, underscores or hyphens, beginning with a letter or digit")
	}
	return nil
}

func hcloudGrantMissing(project string, projects []HetznerProjectCapability) error {
	if project == "" {
		msg := ": set BX_HCLOUD_PROJECT to the configured project name"
		if len(projects) > 1 {
			var names []string
			for _, p := range projects {
				names = append(names, EscapeDisplayName(p.Name))
			}
			slices.Sort(names)
			msg += " (" + strings.Join(names, ", ") + ")"
		}
		return safeSentinel(ErrHCloudUsage, msg)
	}
	return safeSentinel(ErrHCloudGrant, ". Baxter did not authorize project "+EscapeDisplayName(project)+". Check bx caps")
}

// Project selection only chooses the upstream. Baxter checks each API call.
func matchHCloudProject(project string, _ []RequestPairResult, projects []HetznerProjectCapability, _ time.Time) (string, error) {
	if project == "" && len(projects) == 1 {
		project = projects[0].Name
	}
	if project == "" {
		return "", hcloudGrantMissing("", projects)
	}
	if err := validateHCloudProject(project); err != nil {
		return "", err
	}
	return project, nil
}

// HCloudWiring is the environment of a cloud/storage client using one fixed
// project bearer. Its zero value isolates hcloud without adding credentials.
type HCloudWiring struct {
	cloudEndpoint   string
	storageEndpoint string
	token           secret.String
	caFile          string
	expiresAt       time.Time
}

// PrepareHCloud acquires a project bearer and the matching environment.
func (relay *ToolRelay) PrepareHCloud(ctx context.Context, opts SessionOptions) (HCloudWiring, error) {
	getenv := defaultGetenv(opts.Getenv)
	project := getenv(EnvHCloudProject)
	if project != "" {
		if err := validateHCloudProject(project); err != nil {
			return HCloudWiring{}, err
		}
	}
	opts.Mode = CallModeWrapper
	opts.nativeWhenNotEnrolled = project == ""
	opts.checkWorkspace = func(w *Workspace) error {
		if _, err := w.CurrentGenerationID(); err != nil {
			return err
		}
		return nil
	}
	s, err := OpenGatewaySession(ctx, opts)
	if err != nil {
		if project == "" && (errors.Is(err, ErrWorkspaceNotFound) || errors.Is(err, ErrNotEnrolled)) {
			return HCloudWiring{}, ErrHCloudOffline
		}
		return HCloudWiring{}, err
	}
	defer func() { _ = s.Close() }()
	caps, err := s.GetCapabilities(ctx)
	if err != nil {
		return HCloudWiring{}, err
	}
	project, err = matchHCloudProject(project, caps.LiveGrants, caps.HetznerProjects, s.now())
	if err != nil {
		return HCloudWiring{}, err
	}
	caBundle, err := serviceCABundle(getenv)
	if err != nil {
		return HCloudWiring{}, err
	}
	localOrigin, err := relay.start(ctx, s, caBundle)
	if err != nil {
		return HCloudWiring{}, err
	}
	wiring := newHCloudWiring(localOrigin, project)
	if err := wiring.prepareBearer(ctx, s, relay, project, caps.HetznerProjects); err != nil {
		return HCloudWiring{}, err
	}
	if err := s.Workspace.verifyPathMatchesOpenFDLocked(); err != nil {
		return HCloudWiring{}, err
	}
	return wiring, nil
}

func newHCloudWiring(origin, project string) HCloudWiring {
	return HCloudWiring{
		cloudEndpoint:   origin + "/hcloud/" + project + "/v1",
		storageEndpoint: origin + "/hetzner/" + project + "/v1",
		caFile:          localproxy.ChildCAPath,
	}
}

func (w *HCloudWiring) prepareBearer(ctx context.Context, s *GatewaySession, relay *ToolRelay, project string, projects []HetznerProjectCapability) error {
	result, err := s.acquireFixedBearer(ctx, fixedBearerRequest{
		audience: "hetzner/" + project, prefix: bearer.HetznerPrefix,
		missingGrant: func([]GrantNeed) error { return hcloudGrantMissing(project, projects) },
	})
	if err != nil {
		return err
	}
	w.token = relay.bind(result.Token, "/hcloud/"+project+"/v1", "/hetzner/"+project+"/v1")
	w.expiresAt = result.ExpiresAt
	return nil
}
