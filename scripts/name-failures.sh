#!/usr/bin/env bash
# Runs a go test command and names the tests that failed on the page of the
# GitHub Actions run, with the lines around them. The log has everything.
set -uo pipefail

log="$(mktemp)"
trap 'rm -f "$log"' EXIT
"$@" 2>&1 | tee "$log"
status=$?
if [ "$status" -ne 0 ]; then
  # With -v, the messages of a test come before its result, otherwise after it.
  awk '
    /^=== / { next }
    /^ *--- FAIL|^FAIL|^panic:|DATA RACE/ { for (i = n - 7; i < n; i++) if (i in last) print last[i]; delete last; print; after = 8; next }
    after > 0 { after--; print; next }
    { last[n++] = $0; delete last[n - 8] }
  ' "$log" | cut -c1-300 | head -n 60 | sed 's/%/%25/g' | awk '{ printf "%s%%0A", $0 }' |
    sed 's/^/::error title=Failed tests::/'
  echo
fi
exit "$status"
