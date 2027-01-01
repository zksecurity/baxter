package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestReplay(t *testing.T) {
	const input = `{"model":"test","store":false,"reasoning":{"effort":"low"},"input":[{"role":"developer","content":[{"type":"input_text","text":"rules"}]},{"role":"user","content":[{"type":"input_text","text":"Write a policy"}]}]}`
	const file = `{"decision_id":"a","policy_input":` + input + `,"answer":"first"}
{"decision_id":"b","policy_input":` + input + `,"answer":"other"}
{"decision_id":"a","policy_input":` + input + `,"answer":"last"}
`
	var dst bytes.Buffer
	if err := replay(strings.NewReader(file), &dst, "a", false); err != nil || strings.TrimSpace(dst.String()) != input {
		t.Fatalf("request changed: %v %s", err, dst.String())
	}
	dst.Reset()
	if err := replay(strings.NewReader(file), &dst, "a", true); err != nil || !json.Valid(dst.Bytes()) || !strings.Contains(dst.String(), "last") || !strings.Contains(dst.String(), "Diagnostic replay") || strings.Contains(dst.String(), "first") || strings.Contains(dst.String(), "other") {
		t.Fatal("wrong explanatory request", err)
	}
	for _, bad := range []string{"", "torn", `{"msg":"auto_decision","decision_id":"a"}`, strings.ReplaceAll(file, `"store":false`, `"store":true`)} {
		dst.Reset()
		if err := replay(strings.NewReader(bad), &dst, "a", false); err == nil || dst.Len() != 0 {
			t.Error("accepted a missing or invalid trace")
		}
	}
}
