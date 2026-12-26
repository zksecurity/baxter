package gwclient

import (
	"context"
	"crypto/subtle"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/zksecurity/baxter/internal/awsrelay"
	"github.com/zksecurity/baxter/internal/buildinfo"
	"github.com/zksecurity/baxter/internal/localproxy"
	"github.com/zksecurity/baxter/internal/secret"
)

// EnvAWSRelay selects how AWS programs get access. With "1" they send their requests to
// Baxter, which signs them. Otherwise they get credentials of a role template.
const EnvAWSRelay = "BX_AWS_RELAY"

func useAWSRelay(getenv func(string) string) (bool, error) {
	switch getenv(EnvAWSRelay) {
	case "", "0":
		return false, nil
	case "1":
		if getenv(EnvAWSTarget) != "" {
			return false, safeSentinel(ErrAWSUsage, ": "+EnvAWSTarget+" names a role template, which "+EnvAWSRelay+" does not use")
		}
		return true, nil
	}
	return false, safeSentinel(ErrAWSUsage, ": "+EnvAWSRelay+" must be 1 or unset")
}

// AWSRelay reports whether AWS programs send their requests to Baxter.
func AWSRelay(opts SessionOptions) (bool, error) { return useAWSRelay(defaultGetenv(opts.Getenv)) }

const awsLocalID = "BXLOCALREQUEST"

// PrepareAWSCLI and PrepareRun use the same local endpoint and authentication.
// Neither opens the enrollment until a service request actually needs it.
func (relay *ToolRelay) PrepareAWSCLI(ctx context.Context, opts SessionOptions, parent []string) ([]string, error) {
	return relay.startAWS(ctx, opts, parent, true, nil, nil)
}

// startAWS also accepts the existing routes of a mixed bx run invocation.
// That keeps one trust file, certificate and agent identity per command.
func (relay *ToolRelay) startAWS(ctx context.Context, opts SessionOptions, parent []string, cli bool, session *GatewaySession, roots []byte) ([]string, error) {
	ctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	opts.Mode = CallModeWrapper
	until := time.Now().Add(24 * time.Hour)
	var forward http.Handler
	if session != nil {
		until = time.Now().Add(session.generation().NotAfter.Sub(session.now()))
		forward = toolReverseProxy(session)
	}
	open := sync.OnceValues(func() (http.Handler, error) {
		s := session
		if s == nil {
			var err error
			s, err = OpenGatewaySession(ctx, opts)
			if err != nil {
				return nil, err
			}
			timer := time.AfterFunc(s.generation().NotAfter.Sub(s.now()), cancel)
			context.AfterFunc(ctx, func() { timer.Stop(); _ = s.Close() })
		}
		proxy := toolReverseProxy(s)
		proxy.ModifyResponse = func(resp *http.Response) error {
			if advice := resp.Header.Get(awsrelay.AdviceHeader); advice != "" && opts.Warnings != nil && resp.Request.Method == http.MethodHead {
				fmt.Fprintln(opts.Warnings, "bx aws:", SanitizeDisplayText(advice))
			}
			resp.Header.Del(awsrelay.AdviceHeader)
			return nil
		}
		return proxy, nil
	})
	local := localToolToken("bxaws_", 32)
	endpoint, err := localproxy.Start(ctx, until, roots, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if forward != nil && len(r.Header.Values("X-Amz-Security-Token")) == 0 && relay.authorize(r) {
			forward.ServeHTTP(w, r)
			return
		}
		service, region, ok := localAWSIdentity(r, local)
		if !ok {
			awsrelay.WriteProxyError(w, service, http.StatusUnauthorized, "Local AWS authentication required.")
			return
		}
		path, err := awsrelay.ProxyPath(service, region, r.URL.Path)
		if err != nil {
			awsrelay.WriteProxyError(w, service, http.StatusBadRequest, "Unsupported AWS service or region. See bx docs awsrelay.")
			return
		}
		dest, err := open()
		if err != nil {
			awsrelay.WriteProxyError(w, service, http.StatusForbidden, FormatClientError(err))
			return
		}
		r.URL.Path, r.URL.RawPath = path, ""
		r.Header.Set("User-Agent", BinaryName+"/"+buildinfo.Version)
		dest.ServeHTTP(w, r)
	}))
	if err != nil {
		cancel()
		return nil, err
	}
	relay.endpoint = endpoint
	relay.release = func() {
		cancel()
		if session != nil {
			session.HTTPClient.CloseIdleConnections()
		}
	}
	return awsRelayEnvironment(parent, cli, endpoint.Origin, local), nil
}

// The local client’s temporary session value authenticates to the loopback listener.
// Only the service and region survive from its local signing scope. The
// gateway maps the actual method, path, query and body to the required grant.
func localAWSIdentity(r *http.Request, local secret.String) (service, region string, ok bool) {
	auth, tokens := r.Header.Values("Authorization"), r.Header.Values("X-Amz-Security-Token")
	if len(auth) != 1 || len(tokens) != 1 || subtle.ConstantTimeCompare([]byte(tokens[0]), []byte(local.Reveal())) != 1 {
		return "", "", false
	}
	scope, _, found := strings.Cut(auth[0], ",")
	parts := strings.Split(scope, "/")
	if !found || len(parts) != 5 || parts[0] != "AWS4-HMAC-SHA256 Credential="+awsLocalID || parts[4] != "aws4_request" {
		return "", "", false
	}
	for _, k := range []string{"Authorization", "X-Amz-Security-Token", "X-Amz-Content-Sha256", "X-Amz-Date", "Date", "Proxy-Authorization", "Cookie", "Amz-Sdk-Invocation-Id", "Amz-Sdk-Request"} {
		r.Header.Del(k)
	}
	return parts[3], parts[2], true
}

// The CLI and SDKs see an invocation-local identity. Only the trusted proxy
// can use AWS credentials. Preserve normal program settings for bx run.
func awsRelayEnvironment(parent []string, cli bool, origin string, local secret.String) []string {
	env := make([]string, 0, len(parent)+16)
	bypass := "127.0.0.1,localhost"
	for _, kv := range StripBootstrapEnv(parent) {
		name, value, _ := strings.Cut(kv, "=")
		if awsCredentialEnvName(name) || strings.HasPrefix(name, "AWS_ENDPOINT_URL") {
			continue
		}
		switch name {
		case "AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE", "AWS_CREDENTIAL_PROFILES_FILE", "AWS_SDK_LOAD_CONFIG", "BOTO_CONFIG", "AWS_EC2_METADATA_DISABLED",
			"AWS_CA_BUNDLE", "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS", "AWS_USE_DUALSTACK_ENDPOINT", "AWS_USE_FIPS_ENDPOINT", "AWS_REQUEST_CHECKSUM_CALCULATION", "AWS_RESPONSE_CHECKSUM_VALIDATION", "AWS_DATA_PATH", "AWS_AUTH_SCHEME_PREFERENCE":
			continue
		case "HOME":
			if cli {
				continue
			}
		}
		switch strings.ToUpper(name) {
		case "NO_PROXY":
			if !cli && value != "" {
				bypass += "," + value
			}
			continue
		case "HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY":
			if cli {
				continue
			}
		}
		env = append(env, kv)
	}
	if cli {
		env = append(env, "HOME="+isolatedOfflineHome)
	}
	env = append(env, awsrelay.ServiceEndpoints(origin)...)
	return append(env,
		"AWS_CONFIG_FILE=/dev/null", "AWS_SHARED_CREDENTIALS_FILE=/dev/null", "AWS_CREDENTIAL_PROFILES_FILE=/dev/null", "BOTO_CONFIG=/dev/null",
		"AWS_SDK_LOAD_CONFIG=1", "AWS_EC2_METADATA_DISABLED=true",
		"AWS_ENDPOINT_URL="+origin, "AWS_CA_BUNDLE="+localproxy.ChildCAPath,
		"AWS_ACCESS_KEY_ID="+awsLocalID, "AWS_SECRET_ACCESS_KEY=local-placeholder", "AWS_SESSION_TOKEN="+local.Reveal(),
		"AWS_REQUEST_CHECKSUM_CALCULATION=when_required", "AWS_RESPONSE_CHECKSUM_VALIDATION=when_required",
		"NO_PROXY="+bypass, "no_proxy="+bypass)
}
