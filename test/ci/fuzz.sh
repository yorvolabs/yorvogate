#!/bin/sh
# Every fuzz target of the module, one after another, each for a time, and each held to a least number
# of runs: a target that barely ran proves nothing, and Go passes it all the same. Targets are read
# from the source, so a new one is never left out.
#
#   fuzz.sh [TIME]   TIME for each target: 30s (the default), 10m
#
# LEAST is the least number of runs a second (50 by default): the slowest target, which sends each
# input over HTTP, does about 250 on two cores.
set -eu

cd "${FUZZ_DIR:-$(dirname "$0")/../..}"
time=${1:-30s}
least=${LEAST:-50}

case $time in
*[!0-9]*[!sm] | [!0-9]* | '' | *[!0-9sm]*) time_ok=0 ;;
*[0-9]s) time_ok=1 seconds=${time%s} ;;
*[0-9]m) time_ok=1 seconds=$((${time%m} * 60)) ;;
*) time_ok=0 ;;
esac
if [ "$time_ok" -eq 0 ]; then
	echo "fuzz: $time: a number of seconds (30s) or minutes (10m)" >&2
	exit 2
fi
floor=$((seconds * least))

out=$(mktemp)
trap 'rm -f "$out"' EXIT

targets=$(grep -rn --include='*_test.go' '^func Fuzz' cmd internal | sed -n 's/^\(.*\)\/[^/]*_test\.go:[0-9]*:func \(Fuzz[A-Za-z0-9_]*\)(.*/\1 \2/p' | sort)
if [ -z "$targets" ]; then
	echo "fuzz: no target found" >&2
	exit 1
fi

failed=0
while read -r dir name; do
	# -fuzzminimizetime 1x: Go spends up to a minute shrinking each new input, over and over where a
	# target's coverage isn't the same twice, and counts none of it as runs.
	status=0
	go test -run '^$' -fuzz "^$name\$" -fuzztime "$time" -fuzzminimizetime 1x "./$dir" </dev/null >"$out" 2>&1 || status=$?
	runs=$(sed -n 's/.*execs: \([0-9]*\) .*/\1/p' "$out" | tail -1)

	if [ "$status" -ne 0 ]; then
		cat "$out"
		echo "fuzz: $dir $name failed" >&2
		failed=1
	elif [ "${runs:-0}" -lt "$floor" ]; then
		cat "$out"
		echo "fuzz: $dir $name ran ${runs:-0} times in $time, and at least $floor are needed" >&2
		failed=1
	else
		echo "fuzz: $dir $name: $runs runs in $time, no failure"
	fi
done <<T
$targets
T

exit "$failed"
