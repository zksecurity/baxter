package kube

import (
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/zksecurity/baxter/internal/auditlog"
	"github.com/zksecurity/baxter/internal/decider/requestinfo"
)

// Request is one authorization check: what Kubernetes would check itself.
type Request = requestinfo.Kubernetes

// MaxBody is the limit of the API server for one object.
const MaxBody = 3 << 20

// Call is a request that Baxter understands and supports. Nothing of the agent's
// request reaches the cluster except for what is in here.
type Call struct {
	Cluster string
	// Checks all have to be allowed. A server-side apply can also create the object.
	Checks []Request

	method string
	path   string
	query  string
	header http.Header
	body   []byte
	stream bool // the response continues until one side ends it
}

// Refusal is a request that no policy can allow. Its message is safe for the agent.
type Refusal struct {
	Status  int
	Reason  auditlog.DenialCode
	Message string
}

func (e *Refusal) Error() string { return e.Message }

func refuse(status int, reason auditlog.DenialCode, message string) *Refusal {
	return &Refusal{status, reason, message}
}

func unsupported(what string) *Refusal {
	return refuse(http.StatusForbidden, auditlog.DenialUnsupportedOperation, "Baxter does not support "+what+", and no policy can allow it. See bx docs kubectl.")
}

const (
	get              = "get"
	list             = "list"
	watch            = "watch"
	create           = "create"
	update           = "update"
	patch            = "patch"
	remove           = "delete"
	deleteCollection = "deletecollection"
)

// Verbs are all that a request can have.
var Verbs = []string{get, list, watch, create, update, patch, remove, deleteCollection}

// Reads reports whether a verb changes nothing.
func Reads(verb string) bool { return verb == get || verb == list || verb == watch }

// maxName is the longest name of an object in Kubernetes.
const maxName = 253

var (
	segment      = regexp.MustCompile(`^[A-Za-z0-9._:-]+$`)
	groupName    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)
	versionName  = regexp.MustCompile(`^v[a-z0-9]+$`)
	resourceName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)
)

// SplitCluster returns the cluster and the API path of a request to ProxyRoute.
func SplitCluster(path string) (cluster, api string, ok bool) {
	cluster, api, ok = strings.Cut(strings.TrimPrefix(path, ProxyRoute), "/")
	return cluster, "/" + api, ok && ValidCluster(cluster)
}

// Parse reads a request without its body. api is its path in the cluster.
func Parse(cluster, api string, r *http.Request) (*Call, *Refusal) {
	for name := range r.Header {
		if strings.HasPrefix(name, "Impersonate-") || strings.HasPrefix(name, "X-Remote-") {
			return nil, unsupported("impersonation")
		}
	}
	if r.Header.Get("Upgrade") != "" {
		return nil, unsupported("connection upgrades such as exec, attach and port-forward")
	}
	// Another spelling of a path could mean something else to the API server.
	if r.URL.RawPath != "" || r.URL.EscapedPath() != r.URL.Path {
		return nil, invalidPath()
	}
	segments := strings.Split(strings.TrimPrefix(api, "/"), "/")
	for _, s := range segments {
		if len(s) > maxName || !segment.MatchString(s) || s == "." || s == ".." {
			return nil, invalidPath()
		}
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, invalidQuery("The query is malformed.")
	}
	for name, values := range query {
		if len(values) != 1 {
			return nil, invalidQuery("The query parameter " + name + " is repeated.")
		}
	}

	c := &Call{Cluster: cluster, method: r.Method, path: api, header: http.Header{}}
	var allowed []string
	if isDiscovery(segments) {
		if r.Method != http.MethodGet {
			return nil, unsupported("this method on the API description")
		}
		c.Checks, allowed = []Request{{Discovery: true}}, discoveryQuery
	} else {
		req, refusal := parseResource(segments)
		if refusal != nil {
			return nil, refusal
		}
		if req.Verb, refusal = verbOf(r.Method, req.Name != "", query); refusal != nil {
			return nil, refusal
		}
		if refusal := supported(req); refusal != nil {
			return nil, refusal
		}
		if req.Verb == list || req.Verb == watch {
			req.Name = selectedName(query.Get("fieldSelector"))
		}
		c.Checks, allowed = []Request{req}, queryOf(req)
		c.stream = req.Verb == watch || req.Resource == "pods/log" && isTrue(query.Get("follow"))
	}
	for name := range query {
		if !slices.Contains(commonQuery, name) && !slices.Contains(allowed, name) {
			return nil, invalidQuery("Baxter does not support the query parameter " + clip(name) + " here.")
		}
	}
	c.query = query.Encode()
	if refusal := c.setHeaders(r); refusal != nil {
		return nil, refusal
	}
	return c, nil
}

func invalidPath() *Refusal {
	return refuse(http.StatusBadRequest, auditlog.DenialInvalidPath, "Baxter does not recognize this Kubernetes API path. See bx docs kubectl.")
}

func invalidQuery(message string) *Refusal {
	return refuse(http.StatusBadRequest, auditlog.DenialInvalidQuery, message)
}

// clip limits text of the agent in a message to it.
func clip(s string) string {
	if len(s) > 64 || !segment.MatchString(s) {
		return "in this request"
	}
	return s
}

// isDiscovery reports whether a path only describes the API: its groups, versions,
// resources, schemas and the version of the server.
func isDiscovery(s []string) bool {
	switch s[0] {
	case "version":
		return len(s) == 1
	case "api":
		return len(s) == 1 || len(s) == 2 && versionName.MatchString(s[1])
	case "apis":
		return len(s) == 1 || groupName.MatchString(s[1]) && (len(s) == 2 || len(s) == 3 && versionName.MatchString(s[2]))
	case "openapi":
		if len(s) == 2 {
			return s[1] == "v2" || s[1] == "v3"
		}
		return len(s) > 3 && s[1] == "v3" && (s[2] == "api" || s[2] == "apis") && isDiscovery(s[2:])
	}
	return false
}

// parseResource follows RequestInfoFactory of the API server, and refuses what it
// treats specially.
func parseResource(s []string) (Request, *Refusal) {
	var group string
	switch {
	case s[0] == "api" && len(s) > 2 && versionName.MatchString(s[1]):
		s = s[2:]
	case s[0] == "apis" && len(s) > 3 && groupName.MatchString(s[1]) && strings.Contains(s[1], ".") && versionName.MatchString(s[2]):
		group, s = s[1], s[3:]
	case s[0] == "apis" && len(s) > 3 && slices.Contains(shortGroups, s[1]) && versionName.MatchString(s[2]):
		group, s = s[1], s[3:]
	default:
		return Request{}, invalidPath()
	}
	if s[0] == "watch" || s[0] == "proxy" {
		return Request{}, unsupported("the old " + s[0] + " paths")
	}
	var req Request
	// A namespace is in none itself, and neither are its status and finalizers.
	if s[0] == "namespaces" && len(s) > 2 && !(len(s) == 3 && (s[2] == "status" || s[2] == "finalize")) {
		if !resourceName.MatchString(s[1]) {
			return Request{}, invalidPath()
		}
		req.Namespace, s = s[1], s[2:]
	}
	if len(s) > 2 && s[2] == "proxy" {
		return Request{}, unsupported("proxying to pods, services and nodes")
	}
	if len(s) > 3 || !resourceName.MatchString(s[0]) {
		return Request{}, invalidPath()
	}
	req.Resource = s[0]
	if group != "" {
		req.Resource += "." + group
	}
	if len(s) > 1 {
		req.Name = s[1]
	}
	if len(s) > 2 {
		if !resourceName.MatchString(s[2]) {
			return Request{}, invalidPath()
		}
		req.Resource += "/" + s[2]
	}
	return req, nil
}

// shortGroups are the API groups without a domain. All others have one.
var shortGroups = []string{"apps", "autoscaling", "batch", "extensions", "policy"}

// CoreResources are those without an API group. A custom resource always has one.
var CoreResources = []string{
	"bindings", "componentstatuses", "configmaps", "endpoints", "events", "limitranges", "namespaces", "nodes",
	"persistentvolumeclaims", "persistentvolumes", "pods", "podtemplates", "replicationcontrollers",
	"resourcequotas", "secrets", "serviceaccounts", "services",
}

// clusterScoped are the core resources that are in no namespace.
var clusterScoped = []string{"componentstatuses", "namespaces", "nodes", "persistentvolumes"}

// MayHaveNamespace reports whether a cluster-wide request can be about objects in
// namespaces. A path does not say so for a resource with an API group.
func MayHaveNamespace(verb, resource string) bool {
	whole, _, _ := strings.Cut(resource, "/")
	return verb != get && !slices.Contains(clusterScoped, whole)
}

func isTrue(s string) bool { return s == "true" || s == "1" }

func verbOf(method string, named bool, query url.Values) (string, *Refusal) {
	watching := query.Get("watch")
	if query.Has("watch") && !slices.Contains([]string{"true", "false", "1", "0"}, watching) {
		return "", invalidQuery("The query parameter watch must be true or false.")
	}
	switch {
	case method == http.MethodGet && named && !isTrue(watching):
		return get, nil
	case method == http.MethodGet && !named && isTrue(watching):
		return watch, nil
	case method == http.MethodGet && !named:
		return list, nil
	case method == http.MethodPost && !named:
		return create, nil
	case method == http.MethodPut && named:
		return update, nil
	case method == http.MethodPatch && named:
		return patch, nil
	case method == http.MethodDelete && named:
		return remove, nil
	case method == http.MethodDelete:
		return deleteCollection, nil
	case method == http.MethodPost: // such as pods/exec, an eviction or a token
		return create, nil
	}
	return "", unsupported("this method here")
}

// subresources are the supported ones, and the verbs for them. All others can do
// more than read or change their object: run commands, connect to a pod, issue
// tokens, evict, bind or approve.
var subresources = map[string][]string{
	"log":    {get},
	"status": {get},
	"scale":  {get, update, patch},
}

// privileged can give an account more access, whatever API group has them.
var privileged = []string{
	"roles", "rolebindings", "clusterroles", "clusterrolebindings",
	"serviceaccounts", "bindings",
}

// privilegedGroups decide who can do what in the cluster.
var privilegedGroups = []string{
	"rbac.authorization.k8s.io", "authorization.k8s.io", "authentication.k8s.io", "certificates.k8s.io",
	"admissionregistration.k8s.io", "apiregistration.k8s.io", "apiextensions.k8s.io",
}

// Unsupported returns why no policy can allow a resource with any verb, or "".
func Unsupported(resource string) string {
	whole, sub, found := strings.Cut(resource, "/")
	if !found {
		return ""
	}
	if _, ok := subresources[sub]; !ok || sub == "log" && whole != "pods" {
		return "the subresource " + clip(sub)
	}
	return ""
}

// supported applies the limits that are outside of any policy.
func supported(req Request) *Refusal {
	if what := Unsupported(req.Resource); what != "" {
		return unsupported(what)
	}
	whole, sub, _ := strings.Cut(req.Resource, "/")
	if sub != "" && !slices.Contains(subresources[sub], req.Verb) {
		return unsupported("this verb on the subresource " + sub)
	}
	if Reads(req.Verb) {
		return nil
	}
	name, group, _ := strings.Cut(whole, ".")
	if slices.Contains(privileged, name) || slices.Contains(privilegedGroups, group) {
		return refuse(http.StatusForbidden, auditlog.DenialPrivilegeChange, "Baxter does not support changes to "+whole+", as they can give more access to the cluster. No policy can allow it. See bx docs kubectl.")
	}
	if req.Namespace == "" {
		return refuse(http.StatusForbidden, auditlog.DenialClusterWrite, "Baxter only supports changes inside a namespace. No policy can allow a cluster-wide one. See bx docs kubectl.")
	}
	return nil
}

var (
	commonQuery    = []string{"pretty", "timeout"}
	discoveryQuery = []string{"hash"}
	listQuery      = []string{"labelSelector", "fieldSelector", "limit", "continue", "resourceVersion", "resourceVersionMatch", "timeoutSeconds", "watch", "allowWatchBookmarks", "sendInitialEvents", "includeObject"}
	logQuery       = []string{"container", "follow", "previous", "sinceSeconds", "sinceTime", "timestamps", "tailLines", "limitBytes", "stream"}
	writeQuery     = []string{"dryRun", "fieldManager", "fieldValidation", "force"}
	deleteQuery    = []string{"dryRun", "gracePeriodSeconds", "propagationPolicy", "orphanDependents"}
)

// queryOf returns the parameters that a request can have. All others are refused, so
// that a new one of Kubernetes cannot change what a request means.
func queryOf(req Request) []string {
	switch req.Verb {
	case get:
		if req.Resource == "pods/log" {
			return logQuery
		}
		return []string{"resourceVersion", "includeObject", "watch"}
	case list, watch:
		return listQuery
	case remove:
		return deleteQuery
	case deleteCollection:
		return append(slices.Clone(deleteQuery), "labelSelector", "fieldSelector", "limit", "continue", "resourceVersion", "resourceVersionMatch", "timeoutSeconds")
	default:
		return writeQuery
	}
}

// selectedName returns the only object that a field selector lets through, or "".
// Kubernetes authorizes such a list or watch for that name too. A client uses it to
// follow one object.
func selectedName(selector string) string {
	if strings.Contains(selector, `\`) {
		return ""
	}
	var found string
	for term := range strings.SplitSeq(selector, ",") {
		if name, ok := strings.CutPrefix(term, "metadata.name="); ok {
			name = strings.TrimPrefix(name, "=")
			if found != "" || len(name) > maxName || !segment.MatchString(name) {
				return ""
			}
			found = name
		}
	}
	return found
}

const (
	applyPatch = "application/apply-patch+yaml"
	protobuf   = "application/vnd.kubernetes.protobuf" // kubectl creates built-in types with it
)

var patchTypes = []string{"application/json-patch+json", "application/merge-patch+json", "application/strategic-merge-patch+json", applyPatch}

// setHeaders builds the headers for the cluster. It copies the few that select a
// representation, and never an identity.
func (c *Call) setHeaders(r *http.Request) *Refusal {
	for _, name := range []string{"Accept", "If-None-Match"} {
		if value := r.Header.Get(name); value != "" {
			c.header.Set(name, value)
		}
	}
	if strings.EqualFold(r.Header.Get("Accept-Encoding"), "gzip") {
		c.header.Set("Accept-Encoding", "gzip")
	}
	var allowed []string
	switch c.method {
	case http.MethodPost, http.MethodPut, http.MethodDelete:
		allowed = []string{"application/json", protobuf}
	case http.MethodPatch:
		allowed = patchTypes
	default:
		return nil
	}
	raw := r.Header.Values("Content-Type")
	if len(raw) == 0 && c.method == http.MethodDelete {
		return nil
	}
	if len(raw) == 1 && r.Header.Get("Content-Encoding") == "" {
		media, _, err := mime.ParseMediaType(raw[0])
		if err == nil && slices.Contains(allowed, media) {
			c.header.Set("Content-Type", media)
			if media == applyPatch {
				also := c.Checks[0]
				also.Verb = create
				c.Checks = append(c.Checks, also)
			}
			return nil
		}
	}
	return refuse(http.StatusUnsupportedMediaType, auditlog.DenialInvalidBody, "Baxter supports the JSON, protobuf and patch formats of kubectl, without compression.")
}

// SetBody sets the body, after a look at the few things in it that no policy can allow.
func (c *Call) SetBody(body []byte) *Refusal {
	if len(body) == 0 {
		if c.method == http.MethodGet || c.method == http.MethodDelete {
			c.header.Del("Content-Type")
			return nil
		}
		return refuse(http.StatusBadRequest, auditlog.DenialInvalidBody, "The request has no body.")
	}
	if c.method == http.MethodGet || c.header.Get("Content-Type") == "" {
		return refuse(http.StatusBadRequest, auditlog.DenialInvalidBody, "This request cannot have a body.")
	}
	// Only a new secret has a type that counts: Kubernetes never changes it.
	if c.Checks[0].Resource == "secrets" && slices.ContainsFunc(c.Checks, func(r Request) bool { return r.Verb == create || r.Verb == update }) {
		types, ok := secretTypesJSON(body)
		if c.header.Get("Content-Type") == protobuf {
			types, ok = secretTypesProtobuf(body)
		}
		if !ok {
			return refuse(http.StatusBadRequest, auditlog.DenialInvalidBody, "Baxter only supports a secret as one object, with a plain type.")
		}
		for _, kind := range types {
			if slices.Contains(credentialTypes, kind) {
				return refuse(http.StatusForbidden, auditlog.DenialPrivilegeChange, "Baxter does not support secrets of the type "+kind+", as they are credentials for the cluster. No policy can allow it.")
			}
		}
	}
	c.body = body
	return nil
}
