package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/convscope"
)

func splitShellComment(line string) (command, comment string) {
	var quote rune
	for i, r := range line {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			}
		case r == '\'' || r == '"':
			quote = r
		case r == '#' && i > 0 && (line[i-1] == ' ' || line[i-1] == '\t'):
			return strings.TrimSpace(line[:i]), strings.TrimSpace(line[i+1:])
		}
	}
	return strings.TrimSpace(line), ""
}

// shellWords splits a command into words, honouring single and double quotes.
// ok is false for an unterminated quote or an unquoted shell operator, which
// includes the < of an unfilled placeholder.
func shellWords(command string) (words []string, ok bool) {
	var cur strings.Builder
	in, quote := false, rune(0)
	for _, r := range command {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote, in = r, true
		case r == ' ' || r == '\t':
			if in {
				words = append(words, cur.String())
				cur.Reset()
				in = false
			}
		case strings.ContainsRune("|&;<>()$`", r):
			return nil, false
		default:
			cur.WriteRune(r)
			in = true
		}
	}
	if quote != 0 {
		return nil, false
	}
	if in {
		words = append(words, cur.String())
	}
	return words, true
}

// Every policy example in an installed skill should use the same syntax
// the command accepts. A path must be relative to the installed skill.
func TestSkillDatalogExamples(t *testing.T) {
	for path, data := range diskSkillFiles(t) {
		if filepath.Ext(path) == ".dl" {
			if err := convscope.Check(data); err != nil {
				t.Errorf("%s: %v", path, err)
			}
		}
		if filepath.Ext(path) != ".md" {
			continue
		}
		for _, part := range strings.Split(data, "```datalog\n")[1:] {
			program, _, closed := strings.Cut(part, "```")
			if !closed {
				t.Errorf("%s: unclosed Datalog example", path)
				continue
			}
			if err := convscope.Check(program); err != nil {
				t.Errorf("%s: %v", path, err)
			}
		}
	}
}
