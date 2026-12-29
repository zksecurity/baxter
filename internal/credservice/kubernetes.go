package credservice

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/zksecurity/baxter/internal/auditlog"
	"github.com/zksecurity/baxter/internal/grants"
	"github.com/zksecurity/baxter/internal/gwcompat"
	"github.com/zksecurity/baxter/internal/kube"
	"github.com/zksecurity/baxter/internal/membudget"
)

const (
	// maxKubernetesBodies limits the bodies of all agents, and maxAgentKubernetesBodies those
	// of one. The buffer of the largest body has up to 3 times its size while it grows.
	maxKubernetesBodies      = 128 << 20
	maxAgentKubernetesBodies = 32 << 20
	kubernetesBodyTime       = 30 * time.Second
)

// KubernetesOperation serves requests to the API of a cluster on the authenticated agent
// endpoint. Each is parsed, decided by policy and sent with Baxter's own credential.
func (m *Manager) KubernetesOperation(transports *kube.Transports) AgentOperation {
	bodies := &membudget.Budget{Total: maxKubernetesBodies, PerAgent: maxAgentKubernetesBodies}
	return func(w http.ResponseWriter, r *http.Request, identity Identity) (status int) {
		if gwcompat.Check(r.Context()) != nil {
			return gwcompat.Reject(w)
		}
		cluster, api, ok := kube.SplitCluster(r.URL.Path)
		if !ok {
			return kube.WriteError(w, http.StatusBadRequest, "Set BX_KUBE_CLUSTER to the name of a configured cluster. See bx docs kubectl.")
		}
		c := identity.core
		var (
			checks []kube.Request
			auths  []*AuthorizationResult
			reason auditlog.DenialCode
		)
		defer func() {
			c.mu.Lock()
			defer c.unlock()
			// A request that does not parse has nothing to name.
			for i, check := range append(checks, make([]kube.Request, max(0, 1-len(checks)))...) {
				var grantID string
				if i < len(auths) {
					grantID = auths[i].GrantID
				}
				fields := []any{"client", identity.Client(), "agent_id", identity.AgentID(), "principal_id", identity.ID(), "grant", grantID,
					"permission", kube.PermAPI, "target", cluster, "namespace", check.Namespace, "verb", check.Verb, "resource", check.Resource, "name", check.Name,
					"discovery", check.Discovery, "status", status}
				if !reason.IsZero() {
					fields = append(fields, "reason", reason)
				}
				c.queueInfoLocked("kubernetes_request", fields...)
			}
		}()
		refuse := func(refusal *kube.Refusal) int {
			reason = refusal.Reason
			return kube.WriteError(w, refusal.Status, refusal.Message)
		}

		call, refusal := kube.Parse(cluster, api, r)
		if refusal != nil {
			return refuse(refusal)
		}
		checks = call.Checks
		memory := bodies.For(identity.ID())
		defer memory.Release()
		_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(kubernetesBodyTime))
		body, err := memory.ReadAll(http.MaxBytesReader(w, r.Body, kube.MaxBody))
		if err != nil {
			var tooLarge *http.MaxBytesError
			switch {
			case errors.As(err, &tooLarge):
				reason = auditlog.DenialBodyTooLarge
				return kube.WriteError(w, http.StatusRequestEntityTooLarge, "The object is larger than 3 MiB.")
			case errors.Is(err, membudget.ErrBusy):
				reason = auditlog.DenialLimitReached
				return kube.WriteThrottled(w, 5, "Too many large Kubernetes requests at once.")
			}
			reason = auditlog.DenialBodyReadError
			return kube.WriteError(w, http.StatusBadRequest, "Baxter could not read the request.")
		}
		if refusal := call.SetBody(body); refusal != nil {
			return refuse(refusal)
		}

		ctx, cancel := context.WithDeadline(r.Context(), identity.principal().NotAfter())
		defer cancel()
		defer holdOpen(ctx, w)()
		pair := grants.Pair{Permission: kube.PermAPI, Target: grants.Target{Kind: grants.TargetKubeCluster, Cluster: cluster}}
		// An unknown cluster gets the same answer as a denied one, without asking a model.
		if _, ok := c.kubernetesCluster(cluster); !ok {
			reason = auditlog.DenialCredentialUnavailable
			return denyKubernetes(w, cluster, checks[0], nil)
		}
		for _, check := range checks {
			auth, err := c.Authorize(WithKubernetesRequest(ctx, check), identity, pair)
			if limited, ok := errors.AsType[*AutoDecideRateLimitError](err); ok {
				reason = auditlog.DenialRateLimited
				return kube.WriteThrottled(w, limited.RetryAfterSeconds(), limited.Error())
			}
			if errors.Is(err, ErrPolicyUnavailable) {
				reason = auditlog.DenialAccessCheckFailed
				return kube.WriteError(w, http.StatusBadGateway, PolicyUnavailableMessage)
			}
			if err != nil {
				reason = auditlog.DenialAccessDenied
				return denyKubernetes(w, cluster, check, err)
			}
			auths = append(auths, auth)
		}
		// Read the credential before the check that the grants are live. A reload that
		// changes it ends them, so a new grant never comes with an old credential.
		configured, ok := c.kubernetesCluster(cluster)
		for _, auth := range auths {
			var release context.CancelFunc
			ctx, release = auth.BindContext(ctx)
			defer release()
		}
		defer holdOpen(ctx, w)()
		if !ok || ctx.Err() != nil {
			reason = auditlog.DenialGrantEnded
			return kube.WriteError(w, http.StatusForbidden, "Baxter access ended.")
		}
		c.usage.record(kube.UsageName(cluster), c.now().UTC())
		status = http.StatusOK // of a stream that does not end by itself
		return transports.Forward(ctx, w, configured, call)
	}
}

func (c *memoryCore) kubernetesCluster(name string) (kube.ClusterConfig, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	cluster, ok := c.cfg.Kubernetes.Clusters[name]
	return cluster, ok
}

func denyKubernetes(w http.ResponseWriter, cluster string, check kube.Request, err error) int {
	message := "Baxter denied this Kubernetes request. It needs " + kube.Rule(cluster, check) + "."
	var advice string
	if missing, ok := errors.AsType[*MissingGrantError](err); ok {
		if needs := missing.Needs(); len(needs) == 1 {
			advice = needs[0].AdviceText()
		}
	}
	return kube.WriteError(w, http.StatusForbidden, message+" "+cmp.Or(advice, "Check the cluster name and bx caps --full."))
}
