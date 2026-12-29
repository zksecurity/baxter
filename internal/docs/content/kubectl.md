# Kubernetes

Use `BX_KUBE_CLUSTER` to select a configured cluster. `bx caps --full` lists
them when the policy allows `baxter.catalog`. Baxter holds the credential
and checks each API request that kubectl sends.

```sh
export BX_KUBE_CLUSTER=prod
bx kubectl get pods -n web
bx kubectl logs deploy/api -n web --follow
bx kubectl apply -n web -f deployment.yaml
bx kubectl scale deploy/api -n web --replicas=3
```

`bx kubectl` ignores your kubeconfig. Flags that select another server or
identity, such as `--context`, `--server`, `--token` and `--as`, are refused.
Without `-n` the namespace is `default`. Each invocation starts a private
relay on the loopback interface with a token that only works there. Help,
`kustomize` and `version --client` need no enrollment.

## Policy

```datalog
k8s_read_namespace("prod", "web").
allow() :- request("k8s", "prod", "web", "patch", "deployments.apps", "api").
allow() :- request("k8s", "prod", "web", "create", "configmaps").
allow() :- request("k8s.cluster", "prod", "list", "nodes").
```

- `request("k8s", Cluster, Namespace, Verb, Resource, Name)` is for objects in
  a namespace.
- `request("k8s.cluster", Cluster, Verb, Resource, Name)` is for everything else:
  nodes and other objects without a namespace, a namespace itself, and lists
  across all namespaces (`-A`). A rule for `k8s` never covers these.
- `request("k8s.discovery", Cluster)` is for the API groups, resources, schemas
  and version. kubectl needs it for nearly every command.

The verbs are `get`, `list`, `watch`, `create`, `update`, `patch`, `delete` and
`deletecollection`. Write a resource in the plural with its API group and
subresource, as in RBAC: `pods`, `pods/log`, `deployments.apps`,
`deployments.apps/scale`. A `create` has no name. A `list` or `watch` only has one
if it selects a single object with `metadata.name`, as `get pod NAME --watch` does.

One command can need several rules. `apply` reads the object, then creates or
patches it. `apply --server-side` needs both `patch` and `create`. `delete`
also waits with `list` and `watch` unless you add `--wait=false`. `logs` reads
the pod first. A refusal names the missing rule.

A rule does not see the content of an object. Whoever can write a workload
can run any container with any service account of that namespace, including
one that can do more. Reading `secrets` hands you their values.

## Unavailable

No policy can allow these. Baxter refuses them before the cluster sees them.

- `exec`, `attach`, `cp`, `port-forward`, `proxy` and `debug`.
- Impersonation (`--as`), `create token`, `auth can-i` and `auth whoami`.
- Changes to roles, role bindings and service accounts, and secrets that hold
  a service account or bootstrap token.
- Cluster-wide changes, such as to namespaces, nodes, custom resource
  definitions, webhooks and certificate requests.
- `drain`, evictions and changes to a status.
- API paths and query parameters that Baxter does not know, such as `/metrics`.

`bx run kubectl` is different: it runs kubectl with your own kubeconfig.
