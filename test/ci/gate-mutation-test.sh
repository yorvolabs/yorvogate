#!/bin/sh
# Tests gate-mutation.sh on a made-up package, where foo.go and foo_bar.go are in different jobs.
set -eu

script=$(cd "$(dirname "$0")" && pwd)/gate-mutation.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/pkg"
for f in foo foo_bar bar foo_test; do : > "$tmp/pkg/$f.go"; done

export GATE_DIR="$tmp/pkg" GATE_JOBS="$tmp/jobs.txt"
failed=0
fail() { echo "gate-mutation-test: $*" >&2; failed=1; }

# The files each job's EXCLUDE leaves gremlins
mutated() {
	ex=$("$script" exclude "$1")
	for f in foo foo_bar bar; do
		printf '%s\n' "$tmp/pkg/$f.go" | grep -Eq -- "$ex" || printf '%s ' "$f"
	done
}

printf '# a comment\none: foo bar\n\ntwo: foo_bar\n' > "$GATE_JOBS"
"$script" check || fail "check refuses foo and foo_bar in different jobs"
[ "$(mutated one)" = "foo bar " ] || fail "job one mutates '$(mutated one)', not 'foo bar '"
[ "$(mutated two)" = "foo_bar " ] || fail "job two mutates '$(mutated two)', not 'foo_bar '"

printf 'one: foo bar\n' > "$GATE_JOBS"
"$script" check 2>/dev/null && fail "check passes with foo_bar in no job"

printf 'one: foo bar\ntwo: foo_bar foo\n' > "$GATE_JOBS"
"$script" check 2>/dev/null && fail "check passes with foo in two jobs"

printf 'one: foo bar\ntwo: foo_bar gone\n' > "$GATE_JOBS"
"$script" check 2>/dev/null && fail "check passes with a job naming a file that doesn't exist"

printf 'one: foo bar\ntwo: foo_bar\n' > "$GATE_JOBS"
"$script" exclude three 2>/dev/null && fail "exclude passes for a job that doesn't exist"

exit "$failed"
