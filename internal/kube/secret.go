package kube

import (
	"bytes"
	"encoding/json"
	"strings"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/zksecurity/baxter/internal/strictjson"
)

// credentialTypes are of secrets that Kubernetes fills with a credential for an
// account, or accepts as one.
var credentialTypes = []string{"kubernetes.io/service-account-token", "bootstrap.kubernetes.io/token"}

// secretTypesJSON returns the type of a secret in JSON. It is false for what another
// parser could read differently.
func secretTypesJSON(body []byte) (types []string, ok bool) {
	var object map[string]json.RawMessage
	if strictjson.Unmarshal(body, &object) != nil || object == nil {
		return nil, false
	}
	for name, value := range object {
		if !strings.EqualFold(name, "type") {
			continue
		}
		var kind string
		if name != "type" || strictjson.Unmarshal(value, &kind) != nil {
			return nil, false
		}
		types = append(types, kind)
	}
	return types, true
}

// The fields of runtime.Unknown, which wraps each object, and of v1.Secret.
const (
	unknownRaw             = 2
	unknownContentEncoding = 3
	unknownContentType     = 4
	secretType             = 3
)

// secretTypesProtobuf returns each type that a secret in protobuf has. A field can be
// there more than once, so that it does not depend on which one counts.
func secretTypesProtobuf(body []byte) (types []string, ok bool) {
	message, ok := bytes.CutPrefix(body, []byte("k8s\x00"))
	if !ok {
		return nil, false
	}
	found := false
	ok = eachField(message, func(field protowire.Number, value []byte) bool {
		switch field {
		case unknownContentEncoding, unknownContentType:
			return len(value) == 0
		case unknownRaw:
			found = true
			return eachField(value, func(field protowire.Number, value []byte) bool {
				if field == secretType {
					types = append(types, string(value))
				}
				return true
			})
		}
		return true
	})
	return types, ok && found
}

// eachField visits the fields of a message. A value is empty unless it has a length. It
// returns false if the message is malformed or visit does.
func eachField(message []byte, visit func(protowire.Number, []byte) bool) bool {
	for len(message) > 0 {
		field, kind, n := protowire.ConsumeTag(message)
		if n < 0 {
			return false
		}
		message = message[n:]
		var value []byte
		if n = protowire.ConsumeFieldValue(field, kind, message); n < 0 {
			return false
		}
		if kind == protowire.BytesType {
			value, _ = protowire.ConsumeBytes(message)
		}
		if !visit(field, value) {
			return false
		}
		message = message[n:]
	}
	return true
}
