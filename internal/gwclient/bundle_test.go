package gwclient

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/credservice"
	"github.com/zksecurity/baxter/internal/errcode"
)

func advance(rt *realAPITestServer, d time.Duration) {
	rt.mu.Lock()
	rt.now = rt.now.Add(d)
	rt.mu.Unlock()
}

type subTest struct {
	*testing.T
	rt *realAPITestServer
}

func (t subTest) open(getenv GetenvFunc) (*GatewaySession, error) {
	ctx, stop := context.WithCancel(t.Context())
	t.Cleanup(stop)
	return OpenGatewaySession(ctx, SessionOptions{Cwd: t.TempDir(), Mode: CallModeControl, Getenv: getenv, Now: t.rt.Now})
}

func (t subTest) mustOpen(getenv GetenvFunc) (*GatewaySession, CapabilitiesResponse) {
	t.Helper()
	s, err := t.open(getenv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	caps, err := s.GetCapabilities(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return s, caps
}

// box enrolls a sub-identity on a machine that has nothing but the bundle.
func (t subTest) box(s *GatewaySession, parent GetenvFunc, lease time.Duration) (GetenvFunc, InitResult, *Bundle) {
	t.Helper()
	advance(t.rt, time.Second) // enrollments need distinct times
	made, err := s.Mint(t.Context(), lease, parent)
	if err != nil {
		t.Fatal(err)
	}
	b, err := ParseBundle(made.String() + "\n")
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]string{EnvDir: filepath.Join(t.TempDir(), "state")}
	getenv := makeMapGetenv(env)
	res, err := Init(t.Context(), InitOptions{Cwd: t.TempDir(), Getenv: getenv, Now: t.rt.Now, Bundle: b})
	if err != nil {
		t.Fatal(err)
	}
	UseBundledEndpoint("", getenv, func(k, v string) error { env[k] = v; return nil })
	return getenv, res, b
}

func rejected(err error) bool {
	return errors.Is(err, ErrIdentityRejected) || errors.Is(err, ErrCertificateExpired)
}

func TestSubIdentitySharesTheAccessOfItsParent(t *testing.T) {
	rt := startRealAPITestServer(t, time.Now().UTC())
	st := subTest{t, rt}
	parentEnv := rt.env(filepath.Join(t.TempDir(), ".bx"))
	parent, pc := st.mustOpen(parentEnv)
	boxEnv, enrolled, bundle := st.box(parent, parentEnv, 0)
	box, bc := st.mustOpen(boxEnv)

	if enrolled.Name == pc.Name || bc.SubIdentity != enrolled.Name || bc.Name != pc.Name || bc.PrincipalID != pc.PrincipalID || bc.BranchPrefix != pc.BranchPrefix {
		t.Fatalf("box %+v acts as %q (%q), want %q", enrolled, bc.Name, bc.SubIdentity, pc.Name)
	}
	if pc.SubIdentity != "" {
		t.Errorf("the parent is shown as sub-identity %q", pc.SubIdentity)
	}
	for _, s := range []*GatewaySession{parent, box} {
		if key := s.generation().Record.LeafSPKI; s == box && key == parent.generation().Record.LeafSPKI {
			t.Error("the box has the key of its parent")
		}
	}

	// What one of them gets, the other has.
	pair := PairInput{Permission: "github:contents:read", Target: "example/manual-repo"}
	asked, err := box.SubmitRequest(t.Context(), RequestSubmissionInput{Pairs: []PairInput{pair}})
	if err != nil {
		t.Fatal(err)
	}
	view, err := rt.mgr.ReviewRequest(t.Context(), asked.RequestID, rt.approver, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := credservice.WithRequestNonce(credservice.WithApprovalTerms(t.Context(), view.Terms), view.RequestNonce)
	if _, err := rt.mgr.ApproveRequest(ctx, asked.RequestID, rt.approver, nil); err != nil {
		t.Fatal(err)
	}
	if caps, err := parent.GetCapabilities(t.Context()); err != nil || len(caps.LiveGrants) != 1 {
		t.Fatalf("the parent has %d grants, want 1 (%v)", len(caps.LiveGrants), err)
	}

	// bx init reports the box as enrolled, and the bundle works only once.
	if res, err := Init(t.Context(), InitOptions{Cwd: t.TempDir(), Getenv: boxEnv, Now: rt.Now}); err == nil && res.Outcome != InitKept {
		t.Errorf("a second init: %+v", res)
	}
	_, err = Init(t.Context(), InitOptions{Cwd: t.TempDir(), Getenv: makeMapGetenv(map[string]string{EnvDir: filepath.Join(t.TempDir(), "x")}), Now: rt.Now, Bundle: bundle})
	var apiErr *RemoteAPIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusUnauthorized {
		t.Errorf("a used bundle: %v", err)
	}
	// It does not replace an identity.
	if _, err := Init(t.Context(), InitOptions{Cwd: t.TempDir(), Getenv: boxEnv, Now: rt.Now, Bundle: bundle}); !errors.Is(err, errBundleNeedsEmpty) {
		t.Errorf("a bundle in an enrolled workspace: %v", err)
	}

	// A box can mint, too. Removing the first box ends both, but not the parent.
	innerEnv, inner, _ := st.box(box, boxEnv, 0)
	if _, caps := st.mustOpen(innerEnv); caps.Name != pc.Name || caps.SubIdentity != inner.Name {
		t.Errorf("the inner box acts as %q (%q)", caps.Name, caps.SubIdentity)
	}
	snap, err := rt.mgr.StatusSnapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	parents := map[string]string{}
	for _, v := range snap.IdleParents {
		parents[v.Identity.Name] = v.Parent
	}
	if parents[enrolled.Name] != pc.Name || parents[inner.Name] != enrolled.Name {
		t.Errorf("tree on the page: %v", parents)
	}
	if err := rt.mgr.ManageOperator(t.Context(), rt.approver, nil, "delete", enrolled.Name, ""); err != nil {
		t.Fatal(err)
	}
	for name, env := range map[string]GetenvFunc{"box": boxEnv, "inner box": innerEnv} {
		s, err := st.open(env)
		if err == nil {
			_, err = s.GetCapabilities(t.Context())
			s.Close()
		}
		if err == nil {
			t.Errorf("the %s still works after its removal", name)
		}
	}
	if caps, err := parent.GetCapabilities(t.Context()); err != nil || len(caps.LiveGrants) != 1 {
		t.Errorf("after the removal the parent has %d grants, want 1 (%v)", len(caps.LiveGrants), err)
	}

	// Removing the parent ends its boxes.
	otherEnv, _, _ := st.box(parent, parentEnv, 0)
	other, _ := st.mustOpen(otherEnv)
	unused, err := parent.Mint(t.Context(), 0, parentEnv)
	if err != nil {
		t.Fatal(err)
	}
	if err := rt.mgr.ManageOperator(t.Context(), rt.approver, nil, "delete", pc.Name, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := other.GetCapabilities(t.Context()); err == nil {
		t.Error("a box works without its parent")
	}
	if _, err := Init(t.Context(), InitOptions{Cwd: t.TempDir(), Getenv: makeMapGetenv(map[string]string{EnvDir: filepath.Join(t.TempDir(), "x")}), Now: rt.Now, Bundle: unused}); err == nil {
		t.Error("a bundle of a removed parent works")
	}
}

func TestLeaseEndsWithoutRenewal(t *testing.T) {
	rt := startRealAPITestServer(t, time.Now().UTC())
	st := subTest{t, rt}
	parentEnv := rt.env(filepath.Join(t.TempDir(), ".bx"))
	parent, pc := st.mustOpen(parentEnv)
	const lease = 5 * time.Minute
	env, enrolled, _ := st.box(parent, parentEnv, lease)

	if left := enrolled.NotAfter.Sub(rt.Now()); left > lease {
		t.Fatalf("the certificate lasts %v", left)
	}
	first, _ := st.mustOpen(env)
	key := first.generation().Record.LeafSPKI
	// Renewed in time it goes on, with the same key, so that commands with an
	// older certificate still work.
	for range 6 {
		advance(rt, 2*time.Minute)
		s, caps := st.mustOpen(env)
		if !s.Renewed || s.generation().Record.LeafSPKI != key || caps.SubIdentity != enrolled.Name {
			t.Fatalf("renewed=%v, same key=%v, name %q", s.Renewed, s.generation().Record.LeafSPKI == key, caps.SubIdentity)
		}
	}
	advance(rt, lease+time.Second)
	if _, err := st.open(env); !rejected(err) {
		t.Fatalf("after the lease: %v", err)
	}
	if _, caps := st.mustOpen(parentEnv); caps.Name != pc.Name {
		t.Error("the end of the box ended its parent")
	}
	// The key of the box cannot bring it back.
	ws, err := DiscoverExisting(t.Context(), "", env)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	gen, err := ws.LoadCurrentGeneration()
	if err != nil {
		t.Fatal(err)
	}
	gen.Record.Minted = true
	if reviveExpired(t.Context(), ws, gen, first.Endpoint, rt.Now) != nil {
		t.Error("an ended lease was renewed")
	}

	for _, bad := range []time.Duration{time.Second, 2 * time.Hour} {
		var apiErr *RemoteAPIError
		if _, err := parent.Mint(t.Context(), bad, parentEnv); !errors.As(err, &apiErr) || apiErr.Code != errcode.InvalidRequest {
			t.Errorf("a lease of %v: %v", bad, err)
		}
	}
}

// The fixture issues certificates for 7 days.
func TestWorkOfASubIdentityKeepsItsParentAlive(t *testing.T) {
	for _, working := range []bool{true, false} {
		rt := startRealAPITestServer(t, time.Now().UTC())
		st := subTest{t, rt}
		parentEnv := rt.envNoToken(filepath.Join(t.TempDir(), ".bx"))
		if _, err := Init(t.Context(), InitOptions{Cwd: t.TempDir(), Getenv: rt.env(parentEnv(EnvDir)), Now: rt.Now}); err != nil {
			t.Fatal(err)
		}
		parent, pc := st.mustOpen(parentEnv)
		env, _, _ := st.box(parent, parentEnv, 0)
		if working {
			advance(rt, 6*24*time.Hour)
			st.mustOpen(env)
			advance(rt, 2*24*time.Hour)
		} else {
			advance(rt, 8*24*time.Hour)
		}
		s, err := st.open(parentEnv)
		if !working {
			if !rejected(err) {
				t.Errorf("an expired parent without working boxes: %v", err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("the parent of a working box: %v", err)
		}
		if caps, err := s.GetCapabilities(t.Context()); err != nil || caps.Name != pc.Name {
			t.Errorf("the parent is now %q, want %q (%v)", caps.Name, pc.Name, err)
		}
		s.Close()
	}
}

func TestParseBundleRefusesOtherText(t *testing.T) {
	for _, text := range []string{"", "hello", "bxbundle1:", "bxbundle1:!!", "bxbundle1:e30", strings.Repeat("a", MaxBundleBytes+1)} {
		if _, err := ParseBundle(text); err == nil {
			t.Errorf("accepted %.20q", text)
		}
	}
}
