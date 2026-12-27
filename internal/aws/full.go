package aws

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/aws/smithy-go/encoding/httpbinding"
)

// MaxBody is the size of the largest request other than an upload to S3: the code of a
// Lambda function, up to 50 MiB, in base64.
const MaxBody = 70 << 20

// scopedServices are those that parseScoped reads.
var scopedServices = map[string]bool{"s3": true, "ec2": true, "sts": true, "sqs": true, "lambda": true}

// ParseCall prefers a scoped action. Preserve the bytes consumed by the
// bounded API parsers for an unmodeled call. S3 uploads stay streaming.
func (cfg Config) ParseCall(r *http.Request) (*Call, error) {
	if strings.HasPrefix(r.URL.Path, ProxyRoute+"s3/") && r.ContentLength < 0 {
		// HTTP/3 gives no length for a request without a body. Nobody has
		// reserved memory for one with a body, and S3 needs the length too.
		if _, err := io.ReadFull(r.Body, make([]byte, 1)); err != io.EOF {
			return nil, errRequest
		}
		r = r.Clone(r.Context())
		r.Body, r.ContentLength = http.NoBody, 0
	}
	if cfg.FullRoleARN == "" {
		return cfg.parseScoped(r)
	}
	if cfg.RoleARN != "" {
		probe := r.Clone(r.Context())
		var read bytes.Buffer
		if !strings.HasPrefix(r.URL.Path, ProxyRoute+"s3/") {
			if r.ContentLength > 0 && r.ContentLength <= MaxBody {
				read.Grow(int(r.ContentLength)) // growing step by step takes twice as much
			}
			probe.Body = io.NopCloser(io.TeeReader(r.Body, &read))
		}
		if c, err := cfg.parseScoped(probe); err == nil {
			return c, nil
		}
		if read.Len() > 0 {
			r = r.Clone(r.Context())
			r.Body = io.NopCloser(io.MultiReader(&read, r.Body))
		}
	}
	raw, ok := strings.CutPrefix(r.URL.Path, ProxyRoute)
	parts := strings.SplitN(raw, "/", 3)
	if !ok || len(parts) != 3 || !commercialRegion.MatchString(parts[1]) || len(r.Trailer) > 0 || r.URL.User != nil || r.URL.ForceQuery {
		return nil, errRequest
	}
	ep, ok := endpoints[parts[0]]
	if !ok {
		return nil, errRequest
	}
	switch r.Method {
	case "GET", "HEAD", "PUT", "POST", "DELETE", "PATCH":
	default:
		return nil, errRequest
	}
	if ep.signer == "lambda" && strings.HasSuffix(parts[2], "/response-streaming-invocations") {
		// Baxter does not support event streams. Say so before the function runs.
		return nil, errRequest
	}
	host, region := ep.resolve(parts[1])
	path := "/" + parts[2]
	rawPath := httpbinding.EscapePath(path, false)
	if ep.signer != "s3" {
		var ok bool
		if rawPath, ok = escapeSegments(r.URL.EscapedPath(), ProxyRoute+parts[0]+"/"+parts[1]+"/"); !ok {
			return nil, errRequest
		}
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, errRequest
	}
	for k := range query {
		switch strings.ToLower(k) {
		case "x-amz-credential", "x-amz-signature", "x-amz-security-token", "awsaccesskeyid", "signature":
			return nil, errRequest
		}
	}
	req := &http.Request{Method: r.Method, URL: &url.URL{Scheme: "https", Host: host, Path: path, RawPath: rawPath, RawQuery: query.Encode()}, Header: make(http.Header)}
	for k, vs := range r.Header {
		name := http.CanonicalHeaderKey(k)
		switch name {
		case "Authorization", "X-Amz-Security-Token", "X-Amz-Date", "X-Amz-Content-Sha256", "Proxy-Authorization", "X-Amz-Region-Set", "X-Amz-Trailer":
			return nil, errRequest
		case "Content-Type", "Content-Md5", "Content-Disposition", "Content-Encoding", "Content-Language", "Range", "If-Match", "If-None-Match", "If-Modified-Since", "If-Unmodified-Since", "Accept", "Cache-Control", "Expires":
		default:
			if !strings.HasPrefix(name, "X-Amz") {
				continue
			}
		}
		req.Header[name] = vs
	}
	c := &Call{request: req, endpoint: parts[0], service: ep.signer, region: region, Scope: Scope{Permission: PermFull},
		Unscoped: cfg.RoleARN != "" && scopedServices[parts[0]]}
	if ep.signer == "s3" && r.ContentLength >= 0 {
		if r.ContentLength > 5<<30 {
			return nil, errRequest
		}
		if r.ContentLength > 0 {
			req.Body = r.Body
			req.ContentLength = r.ContentLength
		}
		c.hash = "UNSIGNED-PAYLOAD"
		req.Header.Set("X-Amz-Content-Sha256", c.hash)
	} else {
		if r.ContentLength > MaxBody {
			return nil, errRequest
		}
		b, err := io.ReadAll(io.LimitReader(r.Body, MaxBody+1))
		if err != nil || len(b) > MaxBody {
			return nil, errRequest
		}
		if len(b) > 0 {
			req.Body = io.NopCloser(bytes.NewReader(b))
			req.ContentLength = int64(len(b))
		}
		sum := sha256.Sum256(b)
		c.hash = hex.EncodeToString(sum[:])
	}
	return c, nil
}

// escapeSegments writes the rest of a path the way the signer does, and keeps a slash that is
// part of a segment.
func escapeSegments(escaped, prefix string) (string, bool) {
	rest, ok := strings.CutPrefix(escaped, prefix)
	if !ok {
		return "", false
	}
	segments := strings.Split(rest, "/")
	for i, s := range segments {
		plain, err := url.PathUnescape(s)
		if err != nil {
			return "", false
		}
		segments[i] = httpbinding.EscapePath(plain, true)
	}
	return "/" + strings.Join(segments, "/"), true
}

// Operation excludes paths, query strings, headers and bodies.
func (c *Call) Operation() string { return c.request.Method + " " + c.request.URL.Host }

// UseFull switches a validated call to a separately authorized role.
func (c *Call) UseFull() {
	c.Scope = Scope{Permission: PermFull}
	c.Additional = nil
}
