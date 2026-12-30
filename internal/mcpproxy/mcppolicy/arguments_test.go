package mcppolicy

import (
	"fmt"
	"strings"
	"testing"
)

func TestCanonical(t *testing.T) {
	nested := strings.Repeat(`{"a":`, 16) + "1" + strings.Repeat("}", 16)
	for in, want := range map[string]string{
		``:                              `{}`,
		` { } `:                         `{}`,
		`{"b":1,"a":"x"}`:               `{"a":"x","b":1}`,
		`{"a":1.0,"b":1e2,"c":-0}`:      `{"a":1,"b":100,"c":0}`,
		`{"a":0.5,"b":null,"c":[true]}`: `{"a":0.5,"b":null,"c":[true]}`,
		`{"a":"\u0041\/"}`:              `{"a":"A/"}`,
		`{"a":9007199254740991}`:        `{"a":9007199254740991}`,
		// Baxter and a server could read these differently.
		`{"a":9007199254740993}`:   "error",
		`{"a":1e999}`:              "error",
		`{"a":1,"a":2}`:            "error",
		`{"a":1,"\u0061":2}`:       "error",
		`{"repo":1,"Repo":2}`:      "error",
		`{"x":{"k":1,"\u212a":2}}`: "error", // the Kelvin sign
		`{"a":"\ud800"}`:           "error",
		"{\"a\":\"\xff\"}":         "error",
		`{"a":1}{}`:                "error",
		`[]`:                       "error",
		`null`:                     "error",
		`"x"`:                      "error",
		nested:                     "error",
		`{"a":[` + strings.Repeat("1,", 1100) + `1]}`:                                                    "error",
		`{"a":"` + strings.Repeat("x", MaxArguments) + `"}`:                                              "error",
		strings.Repeat(`{"a":`, 14) + `"` + strings.Repeat("x", 100<<10) + `"` + strings.Repeat("}", 14): "error",
	} {
		got, err := Canonical([]byte(in))
		if err != nil {
			got = "error"
		}
		if got != want {
			t.Errorf("%.60s: got %.60s, want %s", in, got, want)
		}
		if err != nil {
			continue
		}
		if again, err := Canonical([]byte(got)); err != nil || again != got {
			t.Errorf("%s is not stable: %s %v", got, again, err)
		}
	}
}

func TestFacts(t *testing.T) {
	facts, err := Facts(`{"a/b":{"~":[1,"1",null,0.5]},"n":-3}`)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range facts {
		got = append(got, fmt.Sprintf("%s %s %v", f.Path, f.JSON, f.Value))
	}
	want := []string{
		`/a~1b {"~":[1,"1",null,0.5]} <nil>`, `/a~1b/~0 [1,"1",null,0.5] <nil>`,
		`/a~1b/~0/0 1 1`, `/a~1b/~0/1 "1" 1`, `/a~1b/~0/2 null <nil>`, `/a~1b/~0/3 0.5 <nil>`, `/n -3 -3`,
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s", strings.Join(got, "\n"))
	}
	if _, integer := facts[2].Value.(int64); !integer {
		t.Error("1 is not an integer")
	}
	if _, text := facts[3].Value.(string); !text {
		t.Error(`"1" is not a string`)
	}
}

func FuzzCanonical(f *testing.F) {
	f.Add([]byte(`{"a":[1,{"b":"x"}],"c":1.5}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		first, err := Canonical(raw)
		if err != nil {
			return
		}
		if second, err := Canonical([]byte(first)); err != nil || second != first {
			t.Fatalf("%q became %q: %v", first, second, err)
		}
	})
}
