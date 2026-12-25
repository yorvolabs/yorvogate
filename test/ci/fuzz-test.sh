#!/bin/sh
# Tests fuzz.sh with a "go" of its own that says what Go's fuzzer says.
set -eu

script=$(cd "$(dirname "$0")" && pwd)/fuzz.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/m/internal/a" "$tmp/m/cmd/b"
printf 'package a\n\nfunc FuzzOne(f *testing.F) {\n' > "$tmp/m/internal/a/one_test.go"
printf 'package b\n\nfunc FuzzTwo(f *testing.F) {\n' > "$tmp/m/cmd/b/two_test.go"
cat > "$tmp/bin/go" <<'GO'
#!/bin/sh
echo "$*" >> "$CALLS"
echo "fuzz: elapsed: 0s, gathering baseline coverage: 0/9 completed"
echo "fuzz: elapsed: 1s, execs: 5 (5/sec), new interesting: 0 (total: 9)"
echo "fuzz: elapsed: 30s, execs: $RUNS (0/sec), new interesting: 1 (total: 10)"
exit "$STATUS"
GO
chmod +x "$tmp/bin/go"

export PATH="$tmp/bin:$PATH" FUZZ_DIR="$tmp/m" CALLS="$tmp/calls" RUNS STATUS
failed=0
fail() { echo "fuzz-test: $*" >&2; failed=1; }

RUNS=1500 STATUS=0
"$script" 30s > "$tmp/said" || fail "two targets that ran enough fail"
[ "$(grep -c 'no failure' "$tmp/said")" -eq 2 ] || fail "not every target ran: $(cat "$tmp/said")"
grep -q 'FuzzOne.*-fuzzminimizetime 1x ./internal/a$' "$CALLS" || fail "FuzzOne wasn't run as it should: $(cat "$CALLS")"

RUNS=1499
"$script" 30s > /dev/null 2>&1 && fail "a target that barely ran passes"
RUNS=2999
"$script" 1m > /dev/null 2>&1 && fail "minutes aren't counted as sixty seconds"
RUNS=1500 STATUS=1
"$script" 30s > /dev/null 2>&1 && fail "a failing target passes"
STATUS=0
for t in 30 5h x s 1h30m; do
	"$script" "$t" > /dev/null 2>&1 && fail "the time $t is taken"
done
rm -r "$tmp/m/internal/a" "$tmp/m/cmd/b"
"$script" 30s > /dev/null 2>&1 && fail "no target at all passes"

exit "$failed"
