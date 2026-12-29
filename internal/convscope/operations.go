package convscope

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path"
	"slices"
	"strings"

	"github.com/zksecurity/baxter/internal/auditlog/logpolicy"
	"github.com/zksecurity/baxter/internal/aws"
	"github.com/zksecurity/baxter/internal/cloudflare"
	"github.com/zksecurity/baxter/internal/decider/requestinfo"
	"github.com/zksecurity/baxter/internal/gitgw/gitpolicy"
	"github.com/zksecurity/baxter/internal/github/githubpolicy"
	"github.com/zksecurity/baxter/internal/hcloudproxy/hetznerpolicy"
	"github.com/zksecurity/baxter/internal/kube"
	"github.com/zksecurity/baxter/internal/sshgw/sshpolicy"
	"github.com/zksecurity/baxter/internal/tokenproxy/secretpolicy"
)

// Operation is something that Baxter can do for an agent. A policy sees a request
// for it as request(Op, Args...), and also with fewer arguments: a rule that leaves
// out the last ones is about all of them.
type Operation struct {
	Op      string
	Args    []string // from broad to narrow; all but the first can be missing in a request
	Service string
	Title   string // for people
	Effect  string // for the permission agent
	Risky   bool   // hard to undo, or reaches far
}

var operations = []Operation{
	{"gh.read", []string{"Repository"}, "GitHub", "Read", "Read code, issues, pull requests, runs and logs through the GitHub API.", false},
	{"git.https", []string{"Method", "Path"}, "Git", "Native HTTPS", "One HTTP request through the native Git proxy to github.com. This includes the whole query and body. A receive-pack request can update any ref. Prefer git.fetch or git.push with bx git.", true},
	{"git.fetch", []string{"GitRepository"}, "Git", "Fetch", "Clone or fetch a repository from its Git host.", false},
	{"git.push", []string{"GitRepository", "Branch"}, "Git", "Push", "Push commits to the branch. A merge is a push to the target branch.", true},
	{"git.delete_branch", []string{"GitRepository", "Branch"}, "Git", "Delete Branch", "Delete the branch.", true},
	{"git.create_tag", []string{"GitRepository", "Tag"}, "Git", "Create Tag", "Create the tag. A version tag can start a release.", true},
	{"git.move_tag", []string{"GitRepository", "Tag"}, "Git", "Move Tag", "Point an existing tag at another commit.", true},
	{"git.delete_tag", []string{"GitRepository", "Tag"}, "Git", "Delete Tag", "Delete the tag.", true},
	{"gh.pr.create", []string{"Repository", "Head", "Base"}, "GitHub", "Open PR", "Open a pull request from the branch Head into Base.", false},
	{"gh.pr.comment", []string{"Repository", "Number"}, "GitHub", "Comment on PR", "Comment on the pull request.", false},
	{"gh.pr.edit", []string{"Repository", "Number"}, "GitHub", "Edit PR", "Change pull request text or its projects. Changing a project also needs project access.", false},
	{"gh.pr.approve", []string{"Repository", "Number"}, "GitHub", "Approve PR", "Submit an approving review on this pull request.", true},
	{"gh.pr.request_changes", []string{"Repository", "Number"}, "GitHub", "Request Changes", "Submit a review requesting changes on this pull request.", false},
	{"gh.pr.review", []string{"Repository", "Number"}, "GitHub", "Review PR", "Submit a comment-only pull request review.", false},
	{"gh.pr.merge", []string{"Repository", "Number"}, "GitHub", "Merge PR", "Merge the pull request. Also requires git.push to its base branch.", true},
	{"gh.pr.state", []string{"Repository", "Number"}, "GitHub", "Change PR State", "Close, reopen or change draft status on the pull request.", false},
	{"gh.issue.edit", []string{"Repository", "Number"}, "GitHub", "Edit Issue Projects", "Change the projects of an issue. Also needs project access.", false},
	{"gh.issue.state", []string{"Repository", "Number"}, "GitHub", "Change Issue State", "Close or reopen the issue.", false},
	{"gh.issue.create", []string{"Repository"}, "GitHub", "Open Issue", "Open an issue.", false},
	{"gh.issue.comment", []string{"Repository", "Number"}, "GitHub", "Comment on Issue", "Comment on the issue.", false},
	{"gh.run.rerun", []string{"Repository", "Number", "Jobs"}, "GitHub", "Rerun Workflow", `Rerun a workflow run. Jobs is "failed" for only the failed ones.`, false},
	{"gh.workflow.dispatch", []string{"Repository", "Workflow", "Ref", "Inputs"}, "GitHub", "Start Workflow", `Start the workflow on a branch or tag. It can deploy or publish. Inputs is "none" or all of them, sorted and encoded as in a URL, such as "deploy=false&suite=unit". They can change what it does, so name them in a rule.`, true},
	{"gh.project.list", []string{"Owner"}, "GitHub Project", "List Projects", "Discover project numbers under an owner. Only projects allowed by gh.project.read are returned and counted.", false},
	{"gh.project.resolve", nil, "GitHub Project", "Resolve Project", "Look up an opaque project or draft ID for a change. The change needs gh.project.write on the resolved project.", false},
	{"gh.project.read", []string{"Project"}, "GitHub Project", "Read", "Read the GitHub project owner/number.", false},
	{"gh.project.write", []string{"Project"}, "GitHub Project", "Change", "Change the GitHub project owner/number and its items.", true},
	{"gh.graphql", []string{"Kind", "Field"}, "GitHub GraphQL", "Select", "One GitHub GraphQL field. Kind is query or mutation. Every returned field and each top-level mutation needs permission. Field is the full path without aliases, such as viewer.repositories.nodes.nameWithOwner. graphql_arg(Path, Name, Value) gives arguments on this path as JSON.", true},
	{"gh.api", []string{"Method", "Path"}, "GitHub API", "Request", "One HTTP request with the access of the whole account, such as gh.api, PUT, api.github.com/repos/acme/widgets/pulls/7/merge. This merges, approves and changes settings.", true},
	{"sign.commit", nil, "Signing", "Sign Commits", "Sign a git commit as the owner. It does not say for which repository.", false},
	{"sign.tag", nil, "Signing", "Sign Tags", "Sign a git tag as the owner. It does not say for which repository.", true},
	{"ssh.exec", []string{"Host", "Account", "Command"}, "SSH", "Run", "Run the command on the host as this account. A shell has no command, and can run any. Compare a command only as a whole: a pattern such as \"ls .*\" also matches \"ls; rm x\".", true},
	{"ssh.sftp", []string{"Host", "Account"}, "SSH", "Transfer Files", "Read and write files on the host as this account.", true},
	{"aws", []string{"Service", "Action", "Region", "Resource", "Function"}, "AWS", "Use", "One IAM action, such as s3, GetObject, eu-west-1, arn:aws:s3:::logs/app.txt. Resource is an ARN, and is missing if the action is for the whole account, such as s3, ListAllMyBuckets. Function is the ARN of the Lambda function that an event source is connected to.", true},
	{"aws.api", []string{"AWSService", "Region", "Method", "Path", "AWSAction"}, "AWS", "API", "A request to another service of AWS than S3, EC2, Lambda, SQS and STS, as it is sent, such as cloudfront, us-east-1, GET, /2020-05-31/distribution. AWSService is its name in the AWS CLI. The path has the query. Many services take each request as POST / and have an AWSAction, such as dynamodb, eu-west-1, POST, /, GetItem. A request does not show on what, such as which table. Without an action it can do anything that the service does at this path.", true},
	{"cloudflare", []string{"Zone", "Method", "Path"}, "Cloudflare", "API", `Send this request to the API of Cloudflare, such as POST /client/v4/zones/0a1b/dns_records. Zone is its name, or "account" for what belongs to the whole account. Without a method: every request.`, true},
	{"hcloud", []string{"Project", "Method", "Path"}, "Hetzner Cloud", "API", "Send this request to the API of Hetzner Cloud, such as DELETE /v1/servers/7. Without a method: every request.", true},
	{"storage", []string{"Project", "Method", "Path"}, "Hetzner Storage", "API", "Send this request to the API of Hetzner Storage, such as GET /v1/storage_boxes. Without a method: every request.", true},
	{"k8s", []string{"Cluster", "Namespace", "KubeVerb", "KubeResource", "ObjectName"}, "Kubernetes", "Namespace", `One request about the objects in a namespace, such as prod, web, patch, deployments.apps, api. The verbs are get, list, watch, create, update, patch, delete and deletecollection. A resource has its API group and subresource as in RBAC, such as pods, pods/log or deployments.apps/scale. create has no name, and list and watch only if they select one object. Writing a workload can run any container with any service account of the namespace. Reading secrets hands them to the agent.`, true},
	{"k8s.cluster", []string{"Cluster", "KubeVerb", "KubeResource", "ObjectName"}, "Kubernetes", "Cluster-Wide", `One read outside of a single namespace, such as prod, list, nodes, or a list of the pods in all namespaces as prod, list, pods. A namespace itself is read this way too. Rules for k8s do not cover it. Baxter supports no cluster-wide changes.`, true},
	{"k8s.discovery", []string{"Cluster"}, "Kubernetes", "Discover", "Read which API groups, resources, schemas and version the cluster has. kubectl needs it for nearly every command. It shows no objects.", false},
	{"secret.use", []string{"Secret", "Destination", "Method", "Path"}, "Secret", "Use", "Use the secret against the destination, a URL. The agent does not see it. Method and Path are of the request.", true},
	{"secret.raw", []string{"Secret"}, "Secret", "Get Value", "Hand the value of the secret itself to the agent.", true},
	{"secret.store", nil, "Stored Secret", "Store", "Store a secret and return its reference. Access to the value requires a separate rule.", false},
	{"secret.list", nil, "Stored Secret", "List", "List metadata for stored secrets the agent created or has accessed.", false},
	{"secret.redeem", []string{"Reference"}, "Stored Secret", "Get Value", "Hand the agent the value of a secret that an agent stored. That agent wrote its description.", true},
	{"secret.delete", []string{"Reference"}, "Stored Secret", "Delete", "Delete a secret that an agent stored. That agent wrote its description.", true},
	{"baxter.catalog", nil, "Baxter", "List Configured Resources", "Show configured repository restrictions, box accounts, secret names and destinations, Cloudflare scopes, Hetzner projects and Kubernetes clusters in bx caps. This does not allow using them.", false},
	{"baxter.logs", nil, "Baxter", "Read Logs", "Read Baxter's log, of all agents.", false},
}

var operationByName = func() map[string]Operation {
	m := map[string]Operation{}
	for _, op := range operations {
		m[op.Op] = op
	}
	return m
}()

// OperationLabel gives the same title and risk marker as the policy view.
// Unknown operations have no title.
func OperationLabel(name string) (title string, risky bool) {
	op := operationByName[name]
	return op.Title, op.Risky
}

// String shows the operation as a policy writes it.
func (o Operation) String() string {
	return fmt.Sprintf("request(%s)", strings.Join(append([]string{fmt.Sprintf("%q", o.Op)}, o.Args...), ", "))
}

// errOneThing refuses what a grant can be for, and a use cannot: a pattern of branches,
// or everything that a permission allows. An exception for one branch or issue would not
// stop a request for all of them.
var errOneThing = errors.New("a request is for one operation on one thing")

// errGraphQL refuses requests that all have the same path and can do anything. Those of gh that
// Baxter reads have operations of their own.
var errGraphQL = errors.New("the path of a GraphQL request does not say what it does")

var errPath = errors.New("the path is not written in the usual way")

// call is what a request asks for, as an operation of the table.
type call struct {
	op         string
	args       []string
	exact      string                  // which of the reads it is, for operation(Name)
	selections []requestinfo.Selection // checked independently for a GraphQL document
	arguments  []requestinfo.Argument  // document table, or this selection’s arguments
}

// callOf reads a request of any service. A permission that it does not know is an
// error, so that nothing is allowed that a policy cannot name.
func callOf(req requestinfo.RequestInfo) (call, error) {
	c, err := parseCall(req)
	if err != nil {
		return c, err
	}
	c.args = trimmed(c.args)
	op, ok := operationByName[c.op]
	if !ok || len(c.args) > len(op.Args) {
		return c, fmt.Errorf("no operation for %q", req.Permission+" "+req.Operation)
	}
	for i, name := range op.Args[:len(c.args)] {
		if lowerCase[name] { // see lowerNames
			c.args[i] = strings.ToLower(c.args[i])
		}
	}
	if slices.Contains(c.args, "") {
		return c, errOneThing // only the last ones can be left out
	}
	if len(op.Args) > 0 && len(c.args) == 0 {
		return c, fmt.Errorf("%s does not say on what", c.op)
	}
	if c.exact == "" {
		c.exact = c.op
	}
	return c, nil
}

// checks gives each path its own Datalog evaluation, including when two
// aliases select the same path with different arguments.
func (c call) checks() []call {
	if len(c.selections) == 0 {
		return []call{c}
	}
	checks := make([]call, 0, len(c.selections))
	for _, s := range c.selections {
		check := call{op: c.op, exact: c.exact, args: []string{c.arg(0), s.Path}}
		for _, i := range s.Arguments {
			check.arguments = append(check.arguments, c.arguments[i])
		}
		checks = append(checks, check)
	}
	return checks
}

// trimmed leaves out what is missing at the end. That asks for all of it.
func trimmed(args []string) []string {
	for len(args) > 0 && args[len(args)-1] == "" {
		args = args[:len(args)-1]
	}
	return args
}

func parseCall(req requestinfo.RequestInfo) (call, error) {
	perm, target, op := req.Permission, req.Target, req.Operation
	if perm == "" {
		perm = op
	}
	if strings.Contains(op, ":") && !strings.Contains(op, " ") {
		if op != perm {
			return call{}, fmt.Errorf("%s is not an operation of %s", op, perm)
		}
		op = "" // the permission again, of a request without an operation
	}
	// AWS signs the path and query as they are written, so there they show all.
	if req.Path != "" && perm != aws.PermAPI && !plainPath(req.Path) {
		return call{}, errPath
	}
	// Both come from Baxter. If they do not fit, one is wrong.
	if perm == aws.PermAPI {
		op = "" // the method and host, for people
	}
	if op == "gh.graphql" || perm == githubpolicy.PermGraphQL {
		if op != "gh.graphql" || req.Permission != githubpolicy.PermGraphQL ||
			len(req.GraphQL) > requestinfo.MaxGraphQLBytes {
			return call{}, errGraphQL
		}
		var doc requestinfo.GraphQL
		if json.Unmarshal(req.GraphQL, &doc) != nil || doc.Kind != "query" && doc.Kind != "mutation" || len(doc.Selections) == 0 || len(doc.Selections) > requestinfo.MaxSelections {
			return call{}, errGraphQL
		}
		for _, s := range doc.Selections {
			if s.Path == "" {
				return call{}, errGraphQL
			}
			for _, i := range s.Arguments {
				if i < 0 || i >= len(doc.Arguments) {
					return call{}, errGraphQL
				}
				path := doc.Arguments[i].Path
				if s.Path != path && !strings.HasPrefix(s.Path, path+".") {
					return call{}, errGraphQL
				}
			}
		}
		return call{op: op, args: []string{doc.Kind}, selections: doc.Selections, arguments: doc.Arguments}, nil
	}
	if op != "" && req.Permission != "" && !fits(op, req.Permission) {
		return call{}, fmt.Errorf("%s is not an operation of %s", op, req.Permission)
	}
	c := func(op string, args ...string) (call, error) { return call{op: op, args: args}, nil }
	if req.Permission == githubpolicy.PermAPI || perm == githubpolicy.PermAPI {
		method, route, ok := strings.Cut(op, " ")
		if !ok {
			return call{}, errOneThing
		}
		if !plainPath(route) {
			return call{}, errPath
		}
		if strings.EqualFold(route, "api.github.com/graphql") {
			return call{}, errGraphQL
		}
		if strings.HasPrefix(route, "github.com/") {
			return c("git.https", method, route)
		}
		return c("gh.api", method, lowerRepositoryIn(route))
	}
	if strings.HasPrefix(op, "git.") || op == "" && perm == githubpolicy.PermContentsWrite {
		if strings.HasPrefix(perm, "github:") {
			target = gitpolicy.GitHub + "/" + target
		}
		target = gitpolicy.Canonical(target)
		if !validGitRepository(target) {
			return call{}, errGitRepository
		}
	}
	switch {
	case op == "git.fetch":
		return c(op, target)
	case isRead(op):
		return call{op: "gh.read", args: []string{target}, exact: op}, nil
	case op == "git.push" || op == "" && perm == githubpolicy.PermContentsWrite,
		strings.HasPrefix(op, "git."):
		// Git has no such names, so it can only be a pattern of a grant. Rules
		// would compare it as one name and miss what else it reaches.
		if strings.Contains(req.Branch+req.Tag, "*") {
			return call{}, errOneThing
		}
		if (req.Branch == "") == (req.Tag == "") {
			return call{}, errOneThing
		}
		switch {
		case op != "" && op != "git.push":
		case req.AllowDelete || req.AllowUpdate:
			// A grant with these flags also allows pushes, or new tags. No operation says all that.
			return call{}, errOneThing
		case req.Tag != "":
			op = "git.create_tag"
		default:
			op = "git.push"
		}
		return c(op, target, req.Branch+req.Tag)
	case op == "gh.workflow.dispatch":
		var w requestinfo.Workflow
		if len(req.Workflow) > maxWorkflow {
			return call{}, errors.New("the inputs of the workflow are too long")
		}
		if len(req.Workflow) > 0 {
			if err := json.Unmarshal(req.Workflow, &w); err != nil {
				return call{}, err
			}
		}
		inputs := url.Values{}
		for name, value := range w.Inputs {
			inputs.Set(name, value)
		}
		// A branch can be called refs/tags/main. Only its full name tells it from the tag.
		ref := w.Ref
		if branch, ok := strings.CutPrefix(ref, "refs/heads/"); ok && !strings.HasPrefix(branch, "refs/") {
			ref = branch
		}
		return c(op, target, w.ID, ref, cmp.Or(inputs.Encode(), "none"))
	case op == "gh.pr.create":
		return c(op, target, req.Head, req.Base)
	case op == "gh.run.rerun":
		return c(op, target, req.Number, req.Jobs)
	case op != "":
		return c(op, target, req.Number)
	}
	switch perm {
	case githubpolicy.PermContentsRead, githubpolicy.PermPullRequestsRead, githubpolicy.PermIssuesRead, githubpolicy.PermActionsRead:
		return c("gh.read", target)
	case githubpolicy.PermPullRequestsWrite, githubpolicy.PermIssuesWrite, githubpolicy.PermActionsWrite:
		return call{}, errOneThing
	case githubpolicy.PermProjectsList:
		return c("gh.project.list", strings.ToLower(target))
	case githubpolicy.PermProjectsResolve:
		return c("gh.project.resolve")
	case githubpolicy.PermProjectsRead:
		return c("gh.project.read", target)
	case githubpolicy.PermProjectsWrite:
		return c("gh.project.write", target)
	case sshpolicy.PermSignCommit:
		return c("sign.commit")
	case sshpolicy.PermSignTag:
		return c("sign.tag")
	case PermCatalog:
		return c("baxter.catalog")
	case logpolicy.PermLogs:
		return c("baxter.logs")
	case aws.PermAPI:
		known, modeled := aws.IsService(req.AWSService)
		if !known || modeled || req.Method == "" || req.AWSRegion == "" || !strings.HasPrefix(req.Path, "/") {
			return call{}, errOneThing
		}
		return c("aws.api", req.AWSService, req.AWSRegion, req.Method, req.Path, req.AWSAction)
	case kube.PermAPI:
		k := req.Kubernetes
		switch {
		case target == "" || strings.Contains(k.Namespace+k.Resource+k.Name, "*"):
			return call{}, errOneThing
		case k == requestinfo.Kubernetes{Discovery: true}:
			return c("k8s.discovery", target)
		case k.Discovery || !slices.Contains(kube.Verbs, k.Verb) || k.Resource == "":
			return call{}, errOneThing
		case k.Namespace == "":
			return c("k8s.cluster", target, k.Verb, k.Resource, k.Name)
		}
		return c("k8s", target, k.Namespace, k.Verb, k.Resource, k.Name)
	case secretpolicy.PermTokenUse:
		if name, destination, ok := strings.Cut(target, "@"); ok {
			return c("secret.use", name, destination, req.Method, req.Path)
		}
		return c("secret.use", "", target, req.Method, req.Path)
	case secretpolicy.PermTokenRaw:
		return c("secret.raw", target)
	case secretpolicy.PermTokenStore:
		return c("secret.store")
	case secretpolicy.PermTokenList:
		return c("secret.list")
	case secretpolicy.PermTokenRedeem:
		return c("secret.redeem", target)
	case secretpolicy.PermTokenDelete:
		return c("secret.delete", target)
	}
	switch perm {
	case hetznerpolicy.PermHCloudRead, hetznerpolicy.PermHCloudWrite, hetznerpolicy.PermHCloudDangerous, hetznerpolicy.PermHCloudDNS,
		hetznerpolicy.PermHetznerStorageRead, hetznerpolicy.PermHetznerStorageWrite, hetznerpolicy.PermHetznerStorageDangerous:
		op, method := "hcloud", req.Method
		if strings.HasPrefix(perm, "hetzner:storage:") {
			op = "storage"
		}
		if method == "" && strings.HasSuffix(perm, ":read") {
			method = "GET"
		}
		// A label or zone in the target only narrows it. A request with a path says more, and
		// one without asks for the whole project.
		project, _, _ := strings.Cut(target, "[")
		project, _, _ = strings.Cut(project, "/")
		return c(op, project, method, req.Path)
	}
	if aws.IsPermission(perm) {
		// A rule of a grant can be for many objects.
		if req.AWSRegion == "" || strings.Contains(req.AWSRegion+req.AWSResource+req.AWSFunctionARN, "*") || req.AWSResource == "" && req.AWSFunctionARN != "" {
			return call{}, errOneThing
		}
		service, action, _ := strings.Cut(strings.TrimPrefix(perm, "aws:"), ":")
		// The function itself is its latest version.
		return c("aws", service, action, req.AWSRegion, strings.TrimSuffix(req.AWSResource, ":$LATEST"), strings.TrimSuffix(req.AWSFunctionARN, ":$LATEST"))
	}
	if strings.HasPrefix(perm, cloudflare.PermissionPrefix) {
		// An API call needs its actual method and path.
		if req.Method == "" {
			return call{}, errOneThing
		}
		return c("cloudflare", target, req.Method, req.Path)
	}
	if strings.HasPrefix(perm, sshpolicy.PermissionPrefix) {
		host, account, mode, err := sshpolicy.ParsePermission(perm, nil)
		if err != nil {
			return call{}, err
		}
		if mode == "sftp" {
			return c("ssh.sftp", host, account)
		}
		if mode != "exec" {
			return call{}, errOneThing
		}
		return c("ssh.exec", host, account, req.Command)
	}
	return call{}, nil
}

// repositoryIn returns the repository that a path of the GitHub API is about, or "", and the
// rest of the path.
func repositoryIn(route string) (repository, rest string) {
	parts := strings.SplitN(route, "/", 5) // host, repos, owner, name, rest
	if len(parts) < 4 || parts[1] != "repos" {
		return "", ""
	}
	if len(parts) == 5 {
		rest = parts[4]
	}
	return parts[2] + "/" + parts[3], rest
}

// lowerRepositoryIn writes the repository in a path in lower case. GitHub takes any.
func lowerRepositoryIn(route string) string {
	repository, _ := repositoryIn(route)
	if repository == "" {
		return route
	}
	host, _, _ := strings.Cut(route, "/")
	prefix := host + "/repos/"
	return prefix + strings.ToLower(repository) + route[len(prefix)+len(repository):]
}

// plainPath reports whether a path is written in the usual way. An API may take another
// way for the same path, which a rule would not know. So whoever wires this in has to give
// the decoded path, without a query.
func plainPath(route string) bool {
	return path.Clean(route) == route && !strings.ContainsAny(route, "%?#\\")
}

// readOperations are the ways to read a repository, for operation(Name).
var readOperations = []string{
	"gh.pr.diff", "gh.run.log", "gh.issue.linked", "gh.pr.linked", "gh.repo.linked", "gh.run.linked",
	"gh.repo.view", "gh.repo.readme", "gh.release.view", "gh.issue.view", "gh.issue.list", "gh.pr.view", "gh.pr.list",
	"gh.run.view", "gh.run.list", "gh.run.jobs", "gh.run.job", "gh.run.annotations", "gh.run.artifacts", "gh.workflow.view", "gh.workflow.list",
}

var errGitRepository = errors.New("a Git repository includes the host, such as github.com/acme/widgets")

func validGitRepository(target string) bool {
	host, path, _ := strings.Cut(target, "/")
	return gitpolicy.ValidHost(host) && gitpolicy.ValidPath(path) && (host != gitpolicy.GitHub || strings.Count(path, "/") == 1)
}

// fits checks the operation against the provider that authenticated the request.
func fits(op, permission string) bool {
	switch permission {
	case gitpolicy.PermFetch:
		return op == "git.fetch"
	case gitpolicy.PermPush:
		return strings.HasPrefix(op, "git.") && op != "git.fetch"
	}
	if !strings.HasPrefix(permission, "github:") {
		return false
	}
	if isRead(op) || op == "git.fetch" {
		return !strings.HasSuffix(permission, ":write")
	}
	service := operationByName[op].Service // callOf refuses an unknown one
	if service == "" {
		return true
	}
	return !strings.HasSuffix(permission, ":read") && (service == "GitHub" || service == "Git" || service == "GitHub Project")
}

func isRead(op string) bool {
	return op == "gh.read" || slices.Contains(readOperations, op)
}

// NameRequest returns a request as a policy sees it. risky is for what is hard to undo, or
// reaches far.
func NameRequest(req requestinfo.RequestInfo) (op string, args []string, risky bool, err error) {
	c, err := callOf(req)
	if err != nil {
		return "", nil, false, err
	}
	return c.op, slices.Clone(c.args), operationByName[c.op].Risky, nil
}

// PermCatalog is the policy input for the optional name inventory in bx caps.
const PermCatalog = "gateway:catalog"
