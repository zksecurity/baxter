# Kubernetes

Use `BX_KUBE_CLUSTER` to select a configured cluster. `bx caps --full` lists
them when the policy allows it. `bx kubectl` ignores your kubeconfig and
refuses flags such as `--context`, `--server`, `--token` and `--as`.

```sh
BX_KUBE_CLUSTER=prod bx kubectl get pods -n web
BX_KUBE_CLUSTER=prod bx kubectl logs deploy/api -n web --follow
BX_KUBE_CLUSTER=prod bx kubectl apply -n web -f deployment.yaml
```

## Policy

Baxter checks each API request, including those kubectl makes to look things up.

```datalog
allow() :- request("k8s.discovery", "prod").
allow() :- request("k8s", "prod", "web", V, R), matches(V, "get|list|watch"), R != "secrets".
allow() :- request("k8s", "prod", "web", "patch", "deployments.apps", "api").
allow() :- request("k8s.cluster", "prod", "list", "nodes").
```

The arguments are cluster, namespace, verb, resource and name. Resources are
plural with their API group, such as `deployments.apps`. `k8s.cluster` has no
namespace and is for nodes, namespaces and lists across all namespaces.
kubectl needs `k8s.discovery` for nearly every command. In a policy,
`k8s_read_namespace("prod", "web").` is short for the first two rules.
`apply` needs `get` with `create` or `patch`. A refusal names the missing rule.
Ask for the namespaces and verbs that the task needs. Name `secrets` only if
the task is about them, as their values are handed to you.

## Refusals

No policy can allow `exec`, `attach`, `cp`, `port-forward`, `proxy`, `debug`,
impersonation, `create token`, changes to RBAC and service accounts, or
cluster-wide changes. Do not look for another way to do these. Tell the user.
Use `bx docs kubectl` for details.
