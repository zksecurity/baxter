package requestinfo

import (
	"encoding/json"
	"strings"
)

// GraphQL describes one parsed operation. Each selection is checked
// independently so arguments of one branch cannot authorize a sibling alias.
type GraphQL struct {
	Kind       string      `json:"kind"`
	Arguments  []Argument  `json:"arguments,omitempty"`
	Selections []Selection `json:"selections"`
}

// Selection is a response leaf or a top-level mutation. Path consists of
// schema field names, without response aliases or client operation names.
type Selection struct {
	Path string `json:"path"`
	// Indexes into GraphQL.Arguments. A large input shared by multiple
	// return fields is stored once, never once per selection.
	Arguments []int `json:"arguments,omitempty"`
}

// Argument holds a resolved argument on the path to one selection. Value is
// JSON so null, "null", false and "false" are distinct in policy.
type Argument struct {
	Path  string `json:"path"`
	Name  string `json:"name"`
	Value string `json:"value"`
}

// StringValue distinguishes a string from other JSON argument values.
func (a Argument) StringValue() (string, bool) {
	var s string
	if len(a.Value) == 0 || a.Value[0] != '"' || json.Unmarshal([]byte(a.Value), &s) != nil {
		return "", false
	}
	return s, true
}

const (
	MaxSelections   = 128
	MaxGraphQLBytes = 256 << 10
)

// Summary can be logged. It contains schema paths, never aliases, client
// operation names, argument values, or any of the mutation body.
func (g GraphQL) Summary() string {
	var b strings.Builder
	b.WriteString(g.Kind)
	for _, s := range g.Selections {
		if b.Len()+len(s.Path) > 256 {
			b.WriteString(" …")
			break
		}
		b.WriteByte(' ')
		b.WriteString(s.Path)
	}
	return b.String()
}
