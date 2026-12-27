package shadow

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// maxShown limits how many decisions a report lists for each group.
const maxShown = 30

// groups are the ways in which the policies and Baxter can differ, the dangerous one first.
var groups = []struct {
	title string
	in    func(Entry) bool
}{
	{"The policies would allow what Baxter did not", func(e Entry) bool { return !e.Allowed && e.Answer == Allow }},
	{"The policies would refuse what Baxter allowed", func(e Entry) bool { return e.Allowed && e.Answer == Refuse }},
	{"The policies would ask a person about what Baxter allowed", func(e Entry) bool { return e.Allowed && e.Answer == Ask }},
	{"Could not be tried", func(e Entry) bool { return e.Answer == Unknown }},
}

// Report writes a summary of the log in dir. It shows what agents asked for, so it is for the
// owner of Baxter.
func Report(dir string, w io.Writer) error {
	entries, damaged, err := readLog(dir)
	if err != nil {
		return err
	}
	if len(entries) == 0 {
		_, err := fmt.Fprintln(w, "The shadow log is empty.")
		return err
	}
	counts := make([]int, len(groups))
	shown := make([][]Entry, len(groups))
	same, calls, dropped := 0, 0, int64(0)
	for _, e := range entries {
		calls += e.ModelCalls
		dropped += e.Dropped
		if e.Allowed == (e.Answer == Allow) && e.Answer != Unknown {
			same++
			continue
		}
		for i, group := range groups {
			if group.in(e) {
				counts[i]++
				shown[i] = append(shown[i], e)
				break
			}
		}
	}
	out := bufio.NewWriter(w)
	const day = "2006-01-02 15:04"
	fmt.Fprintf(out, "%d decisions from %s to %s, %d model calls\n\n", len(entries), entries[0].At.Format(day), entries[len(entries)-1].At.Format(day), calls)
	fmt.Fprintf(out, "%6d  Same as Baxter\n", same)
	for i, group := range groups {
		fmt.Fprintf(out, "%6d  %s\n", counts[i], group.title)
	}
	if dropped > 0 {
		fmt.Fprintf(out, "%6d  Not tried, as there were too many at once\n", dropped)
	}
	if damaged > 0 {
		fmt.Fprintf(out, "%6d  Lines of the log that cannot be read\n", damaged)
	}
	for i, group := range groups {
		if len(shown[i]) == 0 {
			continue
		}
		fmt.Fprintf(out, "\n%s:\n", group.title)
		last := shown[i][max(0, len(shown[i])-maxShown):]
		if len(last) < len(shown[i]) {
			fmt.Fprintf(out, "  (the last %d)\n", len(last))
		}
		for _, e := range last {
			fmt.Fprintf(out, "  %s  %s  %s", e.At.Format(day), plain(e.Agent), plain(strings.Join(e.Operation, " ")))
			for _, detail := range []struct{ name, text string }{{"allowed by", e.By}, {"answer of", e.AnswerBy}, {"goal", e.Goal}, {"error", e.Error}} {
				if detail.text != "" {
					fmt.Fprintf(out, "\n      %s: %s", detail.name, plain(detail.text))
				}
			}
			fmt.Fprintln(out)
		}
	}
	return out.Flush()
}

// plain keeps what an agent wrote from controlling a terminal.
func plain(text string) string {
	quoted := strconv.Quote(text)
	return quoted[1 : len(quoted)-1]
}

func readLog(dir string) (entries []Entry, damaged int, err error) {
	found := false
	for _, name := range []string{oldLogName, logName} {
		f, err := os.Open(filepath.Join(dir, name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, 0, err
		}
		found = true
		lines := bufio.NewScanner(f)
		lines.Buffer(nil, 8<<20)
		for lines.Scan() {
			var e Entry
			if json.Unmarshal(lines.Bytes(), &e) != nil {
				damaged++
				continue
			}
			entries = append(entries, e)
		}
		err = lines.Err()
		_ = f.Close()
		if err != nil {
			return nil, 0, err
		}
	}
	if !found {
		return nil, 0, errors.New("there is no shadow log in this folder")
	}
	slices.SortStableFunc(entries, func(a, b Entry) int { return a.At.Compare(b.At) })
	return entries, damaged, nil
}
