package mcpproxy

import (
	"encoding/base64"
	"encoding/json/jsontext"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/zksecurity/baxter/internal/strictjson"
)

// toolDetails is what Baxter needs from an input schema to make a call.
type toolDetails struct {
	names map[string]bool // of the arguments
	// mirrored are the arguments that a server of 2026-07-28 wants in a header too.
	mirrored []mirrored
}

type mirrored struct {
	header string
	path   []string
}

const (
	mirrorKeyword = "x-mcp-header"
	maxMirrored   = 32
	maxHeaders    = 16 << 10
)

var headerName = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,64}$")

// parseSchema refuses a tool that Baxter could not call as its server expects.
func parseSchema(raw jsontext.Value, modern bool) (toolDetails, bool) {
	var schema map[string]any
	if strictjson.Unmarshal(raw, &schema) != nil || schema == nil || schema["type"] != "object" {
		return toolDetails{}, false
	}
	d := toolDetails{names: map[string]bool{}}
	properties, _ := schema["properties"].(map[string]any)
	for name := range properties {
		d.names[name] = true
	}
	if !modern {
		return d, true // the headers are new
	}
	return d, d.mirror(schema, nil, true, 0) && d.unique()
}

// mirror collects the header annotations. One in a place that depends on the arguments makes
// the whole definition invalid.
func (d *toolDetails) mirror(schema map[string]any, path []string, static bool, depth int) bool {
	if depth > maxSchemaRef {
		return false
	}
	if value, ok := schema[mirrorKeyword]; ok {
		name, _ := value.(string)
		kind, _ := schema["type"].(string)
		if !static || len(path) == 0 || !headerName.MatchString(name) || kind != "string" && kind != "integer" && kind != "boolean" || len(d.mirrored) == maxMirrored {
			return false
		}
		d.mirrored = append(d.mirrored, mirrored{"Mcp-Param-" + name, append([]string(nil), path...)})
	}
	for key, value := range schema {
		switch key {
		case "const", "enum", "default", "examples":
			continue // data, not a schema
		case "properties":
			properties, ok := value.(map[string]any)
			if !ok {
				return false
			}
			for name, property := range properties {
				if child, ok := property.(map[string]any); ok && !d.mirror(child, append(path[:len(path):len(path)], name), static, depth+1) {
					return false
				}
			}
			continue
		}
		var children []any
		switch v := value.(type) {
		case map[string]any:
			children = []any{v}
		case []any:
			children = v
		}
		for _, child := range children {
			if child, ok := child.(map[string]any); ok && !d.mirror(child, path, false, depth+1) {
				return false
			}
		}
	}
	return true
}

func (d *toolDetails) unique() bool {
	seen := map[string]bool{}
	for _, m := range d.mirrored {
		name := strings.ToLower(m.header)
		if seen[name] {
			return false
		}
		seen[name] = true
	}
	return true
}

// check refuses arguments that the tool does not declare, as a policy cannot know what they
// do. It returns the headers for the others.
func (d *toolDetails) check(arguments string) (http.Header, error) {
	var object map[string]any
	if strictjson.Unmarshal([]byte(arguments), &object) != nil {
		return nil, invalid("The arguments of the tool are invalid.")
	}
	for name := range object {
		if !d.names[name] {
			return nil, invalid("The tool has no argument with the name %s.", strconv.QuoteToASCII(name))
		}
	}
	headers, size := http.Header{}, 0
	for _, m := range d.mirrored {
		var value any = object
		for _, name := range m.path {
			parent, _ := value.(map[string]any)
			value = parent[name]
		}
		var text string
		switch v := value.(type) {
		case nil:
			continue // missing or null
		case string:
			text = v
		case bool:
			text = strconv.FormatBool(v)
		case float64:
			if v != math.Trunc(v) {
				return nil, invalid("The argument %s must be an integer.", strconv.QuoteToASCII(strings.Join(m.path, ".")))
			}
			text = strconv.FormatInt(int64(v), 10)
		default:
			return nil, invalid("The argument %s cannot be an object or a list.", strconv.QuoteToASCII(strings.Join(m.path, ".")))
		}
		text = headerValue(text)
		if size += len(m.header) + len(text); size > maxHeaders {
			return nil, invalid("The arguments that the MCP server wants in headers are too large.")
		}
		headers.Set(m.header, text)
	}
	return headers, nil
}

const base64Start, base64End = "=?base64?", "?="

// headerValue writes a value as the specification asks, so that it can have any character.
func headerValue(text string) string {
	plain := strings.Trim(text, " \t") == text && !strings.ContainsFunc(text, func(r rune) bool { return r != '\t' && (r < ' ' || r > '~') })
	if plain && !(strings.HasPrefix(text, base64Start) && strings.HasSuffix(text, base64End)) {
		return text
	}
	return base64Start + base64.StdEncoding.EncodeToString([]byte(text)) + base64End
}
