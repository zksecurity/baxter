package aws

import (
	"bytes"
	"io"
	"net/url"
	"regexp"
	"strings"
)

// APIRequest is a request as it is sent, for a service or option without scoped actions.
type APIRequest struct {
	// Service is the name that the AWS CLI has for it, such as dynamodb.
	Service, Region, Method string
	// Path has the query, which can say what a request does.
	Path string
	// Action is the name of AWS for what the request does, such as GetItem. Many services take
	// every request at the same address and have it in a header or in the body. It is empty
	// if Baxter cannot be sure of it. Then a policy has to allow every action.
	Action string
}

// The services that take every request as a POST to / and find the action in X-Amz-Target, or in
// the field Action of a form. For others, Baxter does not say an action: an agent could put one
// where the service does not look. A service can be added when its protocol is known.
var (
	targetServices = services(`acm athena autoscaling-plans cloudtrail codebuild codecommit codepipeline cognito-identity
		cognito-idp config datapipeline dms dynamodb ecr ecs events firehose fsx glue kinesis kms logs
		organizations route53domains secretsmanager servicediscovery shield ssm states storagegateway swf transcribe
		textract translate waf-regional wafv2 workspaces`)
	formServices = services(`autoscaling cloudformation cloudsearch elasticache elasticbeanstalk elasticloadbalancing iam
		rds redshift sdb ses sns`)
	actionName = regexp.MustCompile(`^[A-Z][A-Za-z0-9]{1,99}$`)
)

func services(names string) map[string]bool {
	out := map[string]bool{}
	for _, name := range strings.Fields(names) {
		out[name] = true
	}
	return out
}

// API describes a call that has no scoped action. It reads the body and puts it back.
func (c *Call) API() APIRequest {
	u := c.request.URL
	out := APIRequest{Service: c.endpoint, Region: c.region, Method: c.request.Method, Path: u.EscapedPath()}
	if u.RawQuery != "" {
		out.Path += "?" + u.RawQuery
	}
	if out.Method != "POST" || out.Path != "/" || c.endpoint == "s3" || c.request.ContentLength > 1<<20 {
		return out
	}
	var body []byte
	if c.request.Body != nil {
		var err error
		if body, err = io.ReadAll(c.request.Body); err != nil {
			return out
		}
		c.request.Body = io.NopCloser(bytes.NewReader(body))
	}
	target := c.request.Header.Values("X-Amz-Target")
	form, formErr := url.ParseQuery(string(body))
	action := ""
	switch {
	case targetServices[c.endpoint] && len(target) == 1 && (formErr != nil || !form.Has("Action")):
		action = target[0][strings.LastIndex(target[0], ".")+1:]
	case formServices[c.endpoint] && len(target) == 0 && formErr == nil && len(form["Action"]) == 1:
		action = form["Action"][0]
	}
	if actionName.MatchString(action) {
		out.Action = action
	}
	return out
}

// IsService reports whether the AWS CLI has a service of this name that Baxter can reach, and
// whether it has scoped actions.
func IsService(name string) (known, scoped bool) {
	_, known = endpoints[name]
	return known, scopedServices[name]
}
