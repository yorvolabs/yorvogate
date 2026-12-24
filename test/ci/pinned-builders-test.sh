#!/bin/sh
# test/ci/pinned-builders.sh, on workflows it must pass and refuse
set -eu

check=$(cd "$(dirname "$0")" && pwd)/pinned-builders.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
failed=0

one=moby/buildkit:v1.2.3@sha256:$(printf '%064d' 1)
two=moby/buildkit:v1.2.3@sha256:$(printf '%064d' 2)

# step [IMAGE]: a step that sets up Buildx, with IMAGE as its BuildKit
step() {
	printf '      - name: Set up Buildx\n        uses: docker/setup-buildx-action@abc # v4\n'
	[ $# -eq 0 ] || printf '        with:\n          driver-opts: image=%s\n' "$1"
}
# expect pass|refuse WHAT: of the workflows a.yaml and b.yaml
expect() {
	if "$check" "$tmp/a.yaml" "$tmp/b.yaml" > "$tmp/out" 2>&1; then got=pass; else got=refuse; fi
	[ "$got" = "$1" ] || { echo "pinned-builders-test: $2: $got, not $1: $(cat "$tmp/out")" >&2; failed=1; }
}

step "$one" > "$tmp/a.yaml"
step "$one" > "$tmp/b.yaml"
expect pass "one BuildKit"
step > "$tmp/b.yaml"
expect refuse "a step without an image"
{ step; printf '      - name: Another\n        with:\n          driver-opts: image=%s\n' "$one"; } > "$tmp/b.yaml"
expect refuse "another step's image"
{ step; printf '        # driver-opts: image=%s\n' "$one"; } > "$tmp/b.yaml"
expect refuse "an image in a comment"
step moby/buildkit:v1.2.3 > "$tmp/b.yaml"
expect refuse "a tag without a digest"
step "$two" > "$tmp/b.yaml"
expect refuse "two BuildKits"
printf '      - uses: docker/setup-qemu-action@abc # v4\n' > "$tmp/b.yaml"
expect refuse "QEMU"
printf 'jobs: {}\n' | tee "$tmp/a.yaml" > "$tmp/b.yaml"
expect refuse "no Buildx at all"

exit $failed
