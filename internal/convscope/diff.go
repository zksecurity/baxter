package convscope

import "strings"

// Change is one line of a unified diff, highlighted just like the Datalog
// view. Zero is a missing line number on that side of the change.
type Change struct {
	Before, After int
	Code          []token
	Gap           bool
}

// Changes includes one line of context on each side of an edit.
func Changes(before, after string) []Change {
	lines := func(p string) []string {
		if p == "" {
			return nil
		}
		return strings.Split(strings.TrimSuffix(p, "\n"), "\n")
	}
	a, b := lines(before), lines(after)
	start := 0
	for start < len(a) && start < len(b) && a[start] == b[start] {
		start++
	}
	endA, endB := len(a), len(b)
	for endA > start && endB > start && a[endA-1] == b[endB-1] {
		endA--
		endB--
	}
	if start == endA && start == endB {
		return nil
	}
	// Bound longest-common-subsequence work for large rewrites. Replace
	// the changed block as a whole if the table would exceed 512 KiB.
	width := endB - start + 1
	var lengths []uint16
	index := func(i, j int) int { return (i-start)*width + j - start }
	if endA > start && endB > start && endA-start+1 <= (256<<10)/width {
		lengths = make([]uint16, (endA-start+1)*width)
		for i := endA - 1; i >= start; i-- {
			for j := endB - 1; j >= start; j-- {
				k := index(i, j)
				if a[i] == b[j] {
					lengths[k] = lengths[k+width+1] + 1
				} else {
					lengths[k] = max(lengths[k+width], lengths[k+1])
				}
			}
		}
	}
	var out []Change
	context := func(i, j int, gap bool) {
		out = append(out, Change{Before: i + 1, After: j + 1, Code: tokens(a[i]), Gap: gap})
	}
	if start > 0 {
		context(start-1, start-1, false)
	}
	for i, j := start, start; i < endA || j < endB; {
		k := index(i, j)
		switch {
		case i < endA && j < endB && a[i] == b[j]:
			first := i
			context(i, j, false)
			for i < endA && j < endB && a[i] == b[j] {
				i++
				j++
			}
			if i > first+1 {
				context(i-1, j-1, i > first+2)
			}
		case i < endA && (j == endB || lengths == nil || lengths[k+width] >= lengths[k+1]):
			out = append(out, Change{Before: i + 1, Code: tokens(a[i])})
			i++
		default:
			out = append(out, Change{After: j + 1, Code: tokens(b[j])})
			j++
		}
	}
	if endA < len(a) {
		context(endA, endB, false)
	}
	return out
}
