# Kubernetes

Agents use `bx kubectl` with clusters that the operator configures. Baxter
holds the credential, verifies the API server and checks each API request
against the client policy. `bx docs kubectl` has the guide for agents.

## Give Baxter an account

Make a service account for Baxter in each cluster. Its RBAC roles limit
every agent, whatever a policy says. Start with read access to one namespace.
This example assumes the `baxter` and `web` namespaces already exist. The
default [view role](https://kubernetes.io/docs/reference/access-authn-authz/rbac/#user-facing-roles)
excludes Secrets, roles and role bindings.

```yaml
apiVersion: v1
kind: ServiceAccount
metadata: {name: baxter, namespace: baxter}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: baxter, namespace: web}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: view}
subjects: [{kind: ServiceAccount, name: baxter, namespace: baxter}]
```

As the operator, use [kubectl create token](https://kubernetes.io/docs/reference/kubectl/generated/kubectl_create/kubectl_create_token/)
for the `baxter` service account in the `baxter` namespace. The API server
determines the actual lifetime. Keep the token in the gateway configuration
and replace it before expiry. Baxter does not renew it. Never bind the
account to `cluster-admin`.

## Configure the cluster

```yaml
kubernetes:
  clusters:
    prod:
      origin: https://k8s.example.internal:6443
      ca: |
        -----BEGIN CERTIFICATE-----
        ...
      token: ...
      description: Production cluster in Frankfurt.
```

- `origin` is an exact `https://host[:port]`. Baxter sends the token only there,
  uses TLS 1.2 or later and never follows a redirect.
- `ca` is the only root for this cluster, usually `certificate-authority-data`
  of a kubeconfig, decoded. Without it Baxter uses the system roots and
  refuses an origin with a private address.
- `token` is the bearer token. Client certificates, `exec` plugins and cloud
  provider logins are not supported.
- The name is what agents set as `BX_KUBE_CLUSTER` and what policies use.

A reload applies changes. Requests and watches that use a changed or removed
cluster end at once. Those of other clusters continue.

## Policies

| Request | Datalog |
| --- | --- |
| In a namespace | `request("k8s", Cluster, Namespace, Verb, Resource, Name)` |
| Outside of a single namespace | `request("k8s.cluster", Cluster, Verb, Resource, Name)` |
| Description of the API | `request("k8s.discovery", Cluster)` |

```datalog
# Read one namespace, including pod logs, without its Secrets.
k8s_read_namespace("prod", "web").
deny() :- request("k8s", "prod", _, _, "secrets").
```

To let the owner approve patches to the `api` deployment, add the following
rule. This requires a separate Kubernetes Role and RoleBinding granting
`patch` on `deployments` in the `apps` group in `web`, with
`resourceNames: ["api"]`. A patch can replace the container image or
service account as well as restart the deployment. Read the
[write precautions](#what-to-know-before-you-allow-writes) first.

```datalog
approval() :- request("k8s", "prod", "web", "patch", "deployments.apps", "api").
```

Baxter derives the arguments as the Kubernetes API server does. A path without
a namespace does not say whether it is a list across all namespaces or an
object that has none, so both are `k8s.cluster`, and a rule for `k8s` covers
neither.

A `deny()` also applies to other ways to the same objects. Denying `get` on
secrets also denies `list` and `watch`, in one namespace and across all.
Denying a read of an object also blocks its `status` and `scale` endpoints.
The [status endpoint](https://kubernetes.io/docs/reference/kubernetes-api/workload-resources/deployment-v1/)
can return the full object, so a denial on `status` also covers reads of
the object itself. Pod logs remain a separate permission.
Denying `patch` also denies `update`, including changes to the replica
count through `scale`. A denial on a whole namespace also
denies lists across all of them, except for core resources that have no
namespace, such as nodes.

An API group is part of the resource. Some objects are in two groups, such as
`events` and `events.events.k8s.io`: a denial has to name both.

## What no policy can allow

Baxter refuses these itself, so that an allowance cannot open them by accident:

- `exec`, `attach`, `portforward`, `proxy` and ephemeral containers. They give a
  connection or a shell that Baxter could not check.
- Impersonation headers. Baxter refuses the request, as dropping them would
  run it as Baxter's account.
- Subresources other than `log` of pods, `status` (read only) and `scale`. This
  includes `serviceaccounts/token` and `pods/eviction`.
- Writes to `rbac.authorization.k8s.io`, `authorization.k8s.io`,
  `authentication.k8s.io`, `certificates.k8s.io`, `admissionregistration.k8s.io`,
  `apiregistration.k8s.io` and `apiextensions.k8s.io`. Writes to resources called
  `roles`, `rolebindings`, `clusterroles`, `clusterrolebindings` or
  `serviceaccounts` in any group.
- New secrets of the types `kubernetes.io/service-account-token` and
  `bootstrap.kubernetes.io/token`.
- All cluster-wide writes.
- Unknown paths and query parameters, bodies over 3 MiB, and YAML bodies for
  secrets.

## What to know before you allow writes

- **A workload write is code execution.** Baxter does not read pod templates. An
  agent that can write a pod, deployment, job or similar can run any image
  with any service account of the namespace, mount its secrets, and reach the
  node if admission allows privileged pods. Enforce the `restricted` [Pod
  Security Standard](https://kubernetes.io/docs/concepts/security/pod-security-standards/)
  there, and keep powerful service accounts in other namespaces.
- Custom resources can have the same effect through their controller, such as a
  GitOps application. Look at what the controller does before you allow a write.
- `update` can create an object for the few types where Kubernetes permits that.
- The names of objects are not hidden in errors of the API server. Its messages
  can also name Baxter's account.
- Kubernetes narrows a `list` or `watch` with `metadata.name` to one object, and
  so does a policy. An aggregated API server that ignores the selector would
  return more.

## Audit

Each request logs `kubernetes_request` with the agent, cluster, namespace, verb,
resource, name and status, and a `reason` if Baxter refused it. A watch or
followed log appears when it ends. The API server logs all requests under
Baxter's account with the client name `baxter/<version>`.

## Testing

`TestIntegrationKubectl` runs the native `kubectl`, `bx` and Baxter against a
fake API server. It needs no cluster. It skips without `kubectl` on `PATH` or
in `GW_KUBECTL`.

```sh
go test -tags e2e -run '^TestIntegrationKubectl$' ./e2e
```
