#!/bin/sh
# Breaks 1.0's contract on purpose, one change at a time, in throwaway copies of the source: a TestThe10* test
# must fail for each, and none without a change. A change that no longer applies, or doesn't build, is a failure
# too: fix it here. Every file of test/contract/1.0 has at least one. Run it at each release candidate, in the
# development container (a few minutes):
#
#   docker compose -f compose.dev.yaml run --rm go test/ci/contract-breaks.sh [JOBS]
set -eu

cd "$(dirname "$0")/../.."
jobs=${1:-4}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export tmp

mkdir "$tmp/source" "$tmp/jobs"
tar cf - --exclude=.git --exclude=node_modules . | tar xf - -C "$tmp/source"

n=0
# change FROZEN-FILE NAME PACKAGE SOURCE-FILE SED-EXPRESSION
change() {
	n=$((n + 1))
	printf '%s\n' "$1" "$2" "$3" "$4" "$5" >"$tmp/jobs/$(printf %02d $n)"
}

gate=./internal/gate
cmd=./cmd/yorvogate
suite=test/differential
config=internal/config/config.go

change - "nothing changed (the gate)" $gate - -
change - "nothing changed (the command)" $cmd - -
change - "nothing changed (the differential suite)" $suite - -
change admin.txt "an answered ask is 400, not 409" $gate internal/gate/approvals_admin.go 's/http.StatusConflict/http.StatusBadRequest/'
change admin.txt "/approvals is /asks" $gate internal/gate/approvals_admin.go 's#GET /approvals"#GET /asks"#'
change admin.txt "/readyz not ready is 500, not 503" $gate internal/gate/admin.go 's/w.WriteHeader(http.StatusServiceUnavailable)/w.WriteHeader(http.StatusInternalServerError)/'
change admin.txt "/healthz is gone" $gate internal/gate/admin.go 's#GET /healthz#GET /livez#'
change webhook.txt "the signature's header is renamed" $gate internal/gate/webhook.go 's/X-YorvoGate-Signature/X-YorvoGate-Hmac/'
change codes.txt "scope.too-many-requests is 503, not 429" $gate internal/gate/limits.go 's/http.StatusTooManyRequests, CodeScopeRequests/http.StatusServiceUnavailable, CodeScopeRequests/'
change codes.txt "scope.container-host-access is renamed" $gate internal/gate/reasons.go 's/"scope.container-host-access"/"scope.host-container"/'
change metrics.txt "a metric is renamed" $gate internal/gate/admin.go 's/"yorvogate_docker_up"/"yorvogate_docker_upp"/'
change trusted.txt "a read needs write" $gate internal/route/endpoints.go 's/read("container.logs"/write("container.logs"/'
change endpoints.txt "the scope status takes a parameter it doesn't know" $gate internal/gate/status.go 's/(key != "listener" /(key != "x-not-a-parameter" \&\& key != "listener" /'
change settings.txt "load_limit is 1 GiB by default" $cmd $config 's/DefaultLoadLimit = 8 << 30/DefaultLoadLimit = 1 << 30/'
change settings.txt "a scope has 8 requests by default" $cmd $config 's/DefaultScopeRequests = 64/DefaultScopeRequests = 8/'
change settings.txt "an approval lasts 1 minute by default" $cmd internal/config/approvals.go 's/DefaultLifetime = 10 \* time.Minute/DefaultLifetime = 1 * time.Minute/'
change settings.txt "body_limit is at most 32 MiB" $cmd $config 's/c.BodyLimit > 64<<20/c.BodyLimit > 32<<20/'
change settings.txt "a scope has at most 4 tokens" $cmd internal/scope/scope.go 's/^const MaxTokens = 8/const MaxTokens = 4/'
change settings.txt "a scope file's certificates may be empty" $cmd internal/scope/scope.go 's/isList \&\& len(list) == 0/isList \&\& len(list) < 0/'
change settings.txt "a trusted listener's clients may be empty" $cmd $config 's/"listeners\[\].clients": /"listeners[].client": /'
change settings.txt "a scope's expires may be empty" $cmd internal/scope/scope.go 's/^	"expires":  /	"expired":  /'
change settings.txt "a list's item may have no value" $cmd $config 's/case none \&\& strings.HasSuffix/case false \&\& strings.HasSuffix/'
change settings.txt "the admin socket's group is any text" $cmd $config 's/a.SocketGroup != "" && !group/a.SocketGroup == "a" \&\& !group/'
change settings.txt "the schema refuses a 0 the build takes" $cmd schemas/yorvogate-config.v1.schema.json 's/"const": 0/"const": 1/'
change cli.txt "a usage error exits 1" $cmd cmd/yorvogate/main.go 's/return 2$/return 1/'
change schemas "a scope file's prefixes are at most 4" $cmd schemas/yorvogate-scope.v1.schema.json 's/"prefixes": {/"prefixes": {"maxItems": 4,/'
change inputs "a state file of version 2 isn't read" $cmd internal/scope/state.go 's/^const stateVersion = 2/const stateVersion = 3/'
change decisions.txt "a runtime that isn't allowed is" $suite internal/gate/containers.go 's/add(CodeRuntime, field("Runtime")/add(CodeLimit, field("Runtime")/'
change decisions.txt "a container with another's hostname joins a shared network" $suite internal/gate/reach.go 's/case !s.hostnameOn(/case false \&\& !s.hostnameOn(/'
change decisions.txt "11 digits name an object" $suite internal/gate/named.go 's/{12,64}/{1,64}/'
change decisions.txt "a privileged exec is started" $suite internal/gate/scoped.go 's/ || \*p.Privileged) {/) {/'
change security-exceptions.txt "a row whose request is allowed" $suite test/contract/1.0/security-exceptions.txt 's/^# JSON), or/system.ping | base | refuse 403 policy.mount | 1.0.1 | none\n&/'

for file in test/contract/1.0/*; do
	file=$(basename "$file")
	if ! grep -qx -- "$file" "$tmp"/jobs/*; then
		echo "contract-breaks: no change breaks test/contract/1.0/$file: add one" >&2
		exit 1
	fi
done

cat >"$tmp/one" <<'ONE'
#!/bin/sh
# One change, in its own copy: a line says what became of it, and it fails unless it's as it should be
job=$1
{ read -r frozen; read -r name; read -r package; read -r file; read -r expression; } <"$job"
copy=$job.copy
cp -r "$tmp/source" "$copy"
cd "$copy" || exit 1

said() { echo "$1: $frozen: $name"; rm -rf "$copy"; exit "$2"; }

if [ "$file" != - ]; then
	sed -i "$expression" "$file"
	if cmp -s "$file" "$tmp/source/$file"; then said "NOT APPLIED" 1; fi
fi

module=.
if [ "$package" = test/differential ]; then
	module=$package package=. CGO_ENABLED=0
	export CGO_ENABLED
fi

cd "$module" || exit 1
if ! go test -count=1 -run '^$' "$package" >"$job.out" 2>&1; then
	sed 's/^/    /' "$job.out"
	said "DOESN'T BUILD" 1
fi

status=0
go test -count=1 -timeout 120s -run '^TestThe10' "$package" >"$job.out" 2>&1 || status=$?

if [ "$file" = - ]; then
	[ "$status" -eq 0 ] && said "passes" 0
	sed 's/^/    /' "$job.out"
	said "FAILS UNCHANGED" 1
fi

[ "$status" -ne 0 ] || said "MISSED" 1
test=$(sed -n 's/^--- FAIL: \([A-Za-z0-9]*\).*/\1/p' "$job.out" | sort -u | tr '\n' ' ')
[ -n "$test" ] || { sed 's/^/    /' "$job.out"; said "FAILED WITHOUT A TEST" 1; }
said "caught by ${test% }" 0
ONE
chmod +x "$tmp/one"

find "$tmp/jobs" -maxdepth 1 -type f -name '[0-9][0-9]' | sort | xargs -P "$jobs" -n 1 "$tmp/one"
