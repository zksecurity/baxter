package mcppolicy

import (
	jsonv2 "encoding/json/v2"
	"errors"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/zksecurity/baxter/internal/strictjson"
)

const (
	// MaxArguments limits the arguments of one call, in bytes of JSON.
	MaxArguments = 256 << 10
	maxDepth     = 16
	maxValues    = 1024
	// maxFacts limits what a policy reads. A nested value is also in each value around it.
	maxFacts = 1 << 20
	// maxInteger is the largest that every JSON implementation reads the same way.
	maxInteger = 1<<53 - 1
)

var (
	errObject  = errors.New("the arguments must be a JSON object without duplicate names or invalid text")
	errSize    = errors.New("the arguments are too large or nested too deeply")
	errNumber  = errors.New("the arguments have a number that Baxter cannot represent exactly. Integers can have up to 53 bits")
	errSpelled = errors.New("the arguments have two names that only differ in case")
)

// Canonical checks the arguments of a call and writes them in the only form that Baxter
// uses: the policy decides about it, a grant is bound to it and the server gets it. So the
// server cannot read something else than what was allowed.
func Canonical(raw []byte) (string, error) {
	if len(raw) == 0 {
		return "{}", nil
	}
	if len(raw) > MaxArguments {
		return "", errSize
	}
	var value any
	if err := strictjson.Unmarshal(raw, &value); err != nil {
		return "", errObject
	}
	object, ok := value.(map[string]any)
	if !ok {
		return "", errObject
	}
	values := 0
	clean, err := canonical(object, 1, &values)
	if err != nil {
		return "", err
	}
	out, err := strictjson.Marshal(clean, jsonv2.Deterministic(true))
	if err != nil {
		return "", errObject
	}
	if len(out) > MaxArguments {
		return "", errSize
	}
	if _, err := Facts(string(out)); err != nil {
		return "", err
	}
	return string(out), nil
}

func canonical(value any, depth int, values *int) (any, error) {
	if *values++; *values > maxValues || depth > maxDepth {
		return nil, errSize
	}
	switch v := value.(type) {
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return nil, errNumber
		}
		if v == math.Trunc(v) {
			// 1.0 and 1e0 are the same number as 1, and a policy has to see that.
			if math.Abs(v) > maxInteger {
				return nil, errNumber
			}
			return int64(v), nil
		}
		return v, nil
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			var err error
			if out[i], err = canonical(item, depth+1, values); err != nil {
				return nil, err
			}
		}
		return out, nil
	case map[string]any:
		out, seen := make(map[string]any, len(v)), make(map[string]bool, len(v))
		for name, item := range v {
			// Some servers ignore case. They could take the other one of repo and Repo.
			folded := fold(name)
			if seen[folded] {
				return nil, errSpelled
			}
			seen[folded] = true
			var err error
			if out[name], err = canonical(item, depth+1, values); err != nil {
				return nil, err
			}
		}
		return out, nil
	}
	return value, nil // a string, a bool or null
}

// fold is equal for two names if strings.EqualFold is true for them.
func fold(name string) string {
	return strings.Map(func(r rune) rune {
		least := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			least = min(least, f)
		}
		return least
	}, name)
}

// Fact is one value in the arguments of a call, at any depth. Path is a JSON pointer (RFC 6901),
// such as /labels/0. JSON is the whole value, so null, "null", 1 and "1" are all different.
type Fact struct {
	Path, JSON string
	Value      any // string, int64, or nil for anything else
}

// Facts lists the values in canonical arguments, but not the object itself.
func Facts(arguments string) ([]Fact, error) {
	var object map[string]any
	if err := strictjson.Unmarshal([]byte(arguments), &object); err != nil || object == nil {
		return nil, errObject
	}
	var out []Fact
	size := 0
	var add func(path string, value any) error
	add = func(path string, value any) error {
		// Integers are in the range where float64 is exact.
		if f, ok := value.(float64); ok && f == math.Trunc(f) {
			value = int64(f)
		}
		text, err := strictjson.Marshal(value, jsonv2.Deterministic(true))
		if err != nil {
			return errObject
		}
		fact := Fact{Path: path, JSON: string(text)}
		switch value.(type) {
		case string, int64:
			fact.Value = value
		}
		if size += len(path) + len(text); size > maxFacts {
			return errSize
		}
		out = append(out, fact)
		switch v := value.(type) {
		case []any:
			for i, item := range v {
				if err := add(path+"/"+strconv.Itoa(i), item); err != nil {
					return err
				}
			}
		case map[string]any:
			for _, name := range slices.Sorted(maps.Keys(v)) {
				if err := add(path+"/"+pointer.Replace(name), v[name]); err != nil {
					return err
				}
			}
		}
		return nil
	}
	for _, name := range slices.Sorted(maps.Keys(object)) {
		if err := add("/"+pointer.Replace(name), object[name]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

var pointer = strings.NewReplacer("~", "~0", "/", "~1")

// Names returns the names of the arguments, sorted.
func Names(arguments string) []string {
	var object map[string]any
	if strictjson.Unmarshal([]byte(arguments), &object) != nil {
		return nil
	}
	return slices.Sorted(maps.Keys(object))
}
