#!/bin/sh
# Scopes whose owner labels have different keys, in front of a real Docker: an object two scopes'
# labels mark is no scope's own, so neither lists it, counts it or prunes it. jane makes such objects
# herself, labelled for a scope that isn't there yet; then that scope comes.
#
# Run it through run.sh. Everything it makes is named ygo-, and every prune is limited by Docker to a
# label only this suite uses.
set -u

dir=/tmp/owners
sockets="$dir/sockets"
project=com.docker.compose.project
job=org.yorvolabs.ygo.job
team=org.yorvolabs.ygo.team
# shellcheck source-path=SCRIPTDIR source=lib.sh
. "$(dirname "$0")/lib.sh"

as() {
	scope=$1
	shift
	DOCKER_HOST="unix://$sockets/$scope.sock" DOCKER_CONFIG="$dir/bare" "$@"
}

cleanup() {
	direct ps -aq --filter name=ygo- | xargs -r docker rm -f >/dev/null 2>&1
	direct network ls -q --filter name=ygo- | xargs -r docker network rm >/dev/null 2>&1
	direct volume ls -q --filter name=ygo- | xargs -r docker volume rm >/dev/null 2>&1
	direct rmi -f ygo-large:1 >/dev/null 2>&1
	[ -n "${gate:-}" ] && kill "$gate" 2>/dev/null
}
trap cleanup EXIT
cleanup

# scope NAME KEY [SUBNET]: its file, renamed into place once whole
scope() {
	printf '{"version": 1, "owner": {"label": "%s", "value": "ygo-%s"}, "prefixes": ["ygo-%s-"]%s}\n' "$2" "$1" "$1" "${3:+, \"subnets\": [\"$3\"]}" > "$dir/scopes/$1.json.new"
	chmod 600 "$dir/scopes/$1.json.new"
	mv "$dir/scopes/$1.json.new" "$dir/scopes/$1.json"
	for _ in $(seq 40); do [ -S "$sockets/$1.sock" ] && break; sleep 0.25; done
	[ -S "$sockets/$1.sock" ] || ko "scope $1: its socket opens" "$(tail -3 "$dir/yorvogate.log")"
}

# make WHO NAME LABEL...: a container (created, never started), a network (with $subnet, when set) and a
# volume of that name
subnet=""
make() {
	who=$1
	name=$2
	shift 2
	labels="--label $yorvolabs_label"
	for l in "$@"; do labels="$labels --label $l"; done
	run=as
	[ "$who" = direct ] && run=run_direct
	# shellcheck disable=SC2086 # the labels are words
	{
		$run "$who" docker create $labels --name "$name" --network none alpine:3.22 true &&
			$run "$who" docker network create ${subnet:+--subnet "$subnet"} $labels "$name" &&
			$run "$who" docker volume create $labels "$name"
	} >/dev/null 2>"$dir/err" || ko "$who makes $name" "$(cat "$dir/err")"
}
run_direct() {
	shift
	env -u DOCKER_HOST -u DOCKER_CONFIG "$@"
}

# there NAME: which of the three Docker has ("container network volume")
there() {
	for kind in container network volume; do direct "$kind" inspect "$1" >/dev/null 2>&1 && printf '%s ' "$kind"; done
}
all='container network volume '

# is NAME WANT GOT
is() { if [ "$2" = "$3" ]; then ok "$1"; else ko "$1" "got '$3', want '$2'"; fi; }

# lists WHO: the names it lists of each kind
lists() {
	{
		as "$1" docker ps -a --format '{{.Names}}'
		as "$1" docker network ls --format '{{.Name}}'
		as "$1" docker volume ls --format '{{.Name}}'
	} 2>&1 | sort | tr '\n' ' '
}

# prunes WHO [ARGS]: everything unused it may, kind by kind; what they said is in $dir/pruned
prunes() {
	who=$1
	shift
	{
		as "$who" docker container prune -f "$@"
		as "$who" docker network prune -f "$@"
		as "$who" docker volume prune -a -f "$@"
	} >"$dir/pruned" 2>&1
}

mkdir -p "$dir/scopes" "$sockets" "$dir/bare"
cat > "$dir/yorvogate.yaml" <<EOF
version: 1
upstream: unix:///var/run/docker.sock
listeners:
  - name: tenants
    scope_sockets: $sockets
    mode: scoped
    scopes: $dir/scopes
  - name: orchestrator
    address: tcp://127.0.0.1:2380
    mode: trusted
    allow: {system: read}
EOF
without_lsm "$dir/yorvogate.yaml"
direct image inspect alpine:3.22 >/dev/null 2>&1 || direct pull -q alpine:3.22 >/dev/null

${YORVOGATE:-/yorvogate/yorvogate} serve --config "$dir/yorvogate.yaml" 2> "$dir/yorvogate.log" &
gate=$!
scope jane "$project"

say "== jane labels objects for a scope that isn't there yet"
make jane ygo-jane-own "$project=ygo-jane"
make jane ygo-jane-planted "$project=ygo-jane" "$job=ygo-nine"
is "jane lists both as her own" "ygo-jane-own ygo-jane-own ygo-jane-own ygo-jane-planted ygo-jane-planted ygo-jane-planted " "$(lists jane)"

say "== That scope comes: what both labels mark is neither's"
scope nine "$job"
make nine ygo-nine-own "$job=ygo-nine"
is "nine lists its own alone" "ygo-nine-own ygo-nine-own ygo-nine-own " "$(lists nine)"
is "jane lists her own alone" "ygo-jane-own ygo-jane-own ygo-jane-own " "$(lists jane)"
is "nine counts its own container alone" 1 "$(as nine docker info --format '{{.Containers}}' 2>&1)"
for kind in container network volume; do
	if as nine docker "$kind" inspect ygo-jane-planted >/dev/null 2>"$dir/err"; then ko "nine can't inspect the $kind"; else ok "nine can't inspect the $kind"; fi
done
taken=$(printf 'GET /_yorvogate/v1/scopes/jane HTTP/1.1\r\nHost: gate\r\nConnection: close\r\n\r\n' | { cat; sleep 2; } | nc 127.0.0.1 2380)
is "the operator sees all three in jane's status" 3 "$(printf '%s' "$taken" | grep -o '"name":"ygo-jane-planted","owner":"scope nine"' | wc -l | tr -d ' ')"

say "== Each prunes its own, and leaves what both labels mark"
prunes nine
is "nine's prunes leave it" "$all" "$(there ygo-jane-planted)"
is "nine's prunes remove nine's own" "" "$(there ygo-nine-own)"
is "nine's prunes leave jane's own" "$all" "$(there ygo-jane-own)"
# Planted again if a prune took it, so each check stands alone
direct volume inspect ygo-jane-planted >/dev/null 2>&1 || make direct ygo-jane-planted "$project=ygo-jane" "$job=ygo-nine"
prunes jane
is "jane's prunes leave it" "$all" "$(there ygo-jane-planted)"
is "jane's prunes remove jane's own" "" "$(there ygo-jane-own)"
if [ "$(grep -c '"msg":"allowed".*"other_owners_total":1' "$dir/yorvogate.log")" -ge 6 ]; then ok "each prune's line says what it left out"; else ko "each prune's line says what it left out" "$(grep prune "$dir/yorvogate.log" | tail -3)"; fi

say "== What no one label leaves out: nothing is pruned"
scope blue "$team"
make direct ygo-jane-blue "$project=ygo-jane" "$team=ygo-blue"
make jane ygo-jane-own "$project=ygo-jane"
prunes jane
is "jane's prunes are refused" 3 "$(grep -c "yorvogate: .*prune: .* is also marked as another scope's, and no one label has Docker leave them all out" "$dir/pruned")"
is "and remove nothing" "$all$all$all" "$(there ygo-jane-own)$(there ygo-jane-planted)$(there ygo-jane-blue)"
make nine ygo-nine-own "$job=ygo-nine"
prunes nine
is "nine's still prune: one scope can't block another's" "" "$(there ygo-nine-own)"
is "and leave it" "$all" "$(there ygo-jane-planted)"

say "== A request's own label! can't be joined by YorvoGate's"
make nine ygo-nine-own "$job=ygo-nine"
prunes nine --filter 'label!=keep'
is "nine's prunes are refused" 3 "$(grep -c "beside the request's own label! filter" "$dir/pruned")"
is "and remove nothing" "$all$all" "$(there ygo-nine-own)$(there ygo-jane-planted)"

say "== However much one scope makes, it can't keep another from pruning"
# 18 of each kind, each with nearly 1 MiB of labels: over 16 MiB a list
big=$(head -c 60000 /dev/zero | tr '\0' p)
padded=""
# Subnets of its own, read within 2 seconds: only then may it name its networks'
scope jane "$project" 10.231.77.0/24
sleep 5
for i in $(seq 16); do padded="$padded org.yorvolabs.ygo.pad$i=$big"; done
for i in $(seq 18); do
	# Of their own: Docker's default pools have about 30 networks
	subnet="10.231.77.$((i * 8))/29"
	# shellcheck disable=SC2086 # the labels are words
	make jane "ygo-jane-big-$i" "$project=ygo-jane" "$job=ygo-ten" $padded
done
subnet=""
scope ten "$job"
make ten ygo-ten-own "$job=ygo-ten"
is "ten lists its own alone" "ygo-ten-own ygo-ten-own ygo-ten-own " "$(lists ten)"
is "ten counts its own container alone" 1 "$(as ten docker info --format '{{.Containers}}' 2>&1)"
prunes ten
is "ten's prunes remove ten's own" "" "$(there ygo-ten-own)"
is "and leave what both labels mark" "$all$all" "$(there ygo-jane-big-1)$(there ygo-jane-big-18)"

say "== An image too large to list fails no one's list"
# 33 MiB of labels, as a pulled image may have: one layer (an empty archive), and its configuration
large="$dir/large"
mkdir -p "$large"
head -c 1024 /dev/zero > "$large/layer.tar"
{
	printf '{"architecture":"amd64","os":"linux","config":{"Labels":{"pad":"'
	head -c 34603008 /dev/zero | tr '\0' a
	printf '"}},"rootfs":{"type":"layers","diff_ids":["sha256:%s"]}}' "$(sha256sum "$large/layer.tar" | cut -d' ' -f1)"
} > "$large/config.json"
printf '[{"Config":"config.json","RepoTags":["ygo-large:1"],"Layers":["layer.tar"]}]' > "$large/manifest.json"
tar -cf "$dir/large.tar" -C "$large" manifest.json config.json layer.tar
before=$(as ten docker images -q 2>&1 | sort | uniq)
count=$(as ten docker info --format '{{.Images}}' 2>&1)
direct load -q -i "$dir/large.tar" >/dev/null 2>"$dir/err" || ko "Docker has it" "$(cat "$dir/err")"
if direct image inspect ygo-large:1 >/dev/null 2>&1; then ok "Docker has it"; else ko "Docker has it"; fi
is "ten lists the images it did" "$before" "$(as ten docker images -q 2>&1 | sort | uniq)"
is "ten counts the images it did" "$count" "$(as ten docker info --format '{{.Images}}' 2>&1)"
refused "ten can't run it" "the image ygo-large:1 is described in over 1048576 bytes" as ten docker create --name ygo-ten-large --label "$job=ygo-ten" --network none ygo-large:1 true
if grep -q '"msg":"images left out".*"images_left_out":1' "$dir/yorvogate.log"; then ok "the log says one was left out"; else ko "the log says one was left out"; fi
direct rmi -f ygo-large:1 >/dev/null 2>&1

keep_log "$dir/yorvogate.log" owners
say "$passed passed, $failed failed"
[ "$failed" = 0 ]
