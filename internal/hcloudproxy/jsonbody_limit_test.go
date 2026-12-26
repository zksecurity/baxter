package hcloudproxy

import (
	"strings"
	"testing"
)

func TestJSONBodyWithManyValues(t *testing.T) {
	body := func(n int) []byte { return []byte(`{"a":[` + strings.TrimSuffix(strings.Repeat("{},", n), ",") + `]}`) }
	if _, err := DecodeStrictJSONObject(body(1000)); err != nil {
		t.Error(err)
	}
	if _, err := DecodeStrictJSONObject(body(maxJSONTokens)); err == nil {
		t.Error("a body with very many values was decoded")
	}
	// A large zone file is one value.
	if _, err := DecodeStrictJSONObject([]byte(`{"zonefile":"` + strings.Repeat("a", 8<<20) + `"}`)); err != nil {
		t.Error(err)
	}
}
