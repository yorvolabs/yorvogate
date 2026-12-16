#!/bin/sh
# Tests release-check.sh's tags on a made-up repository: signed by a made-up signer, on main, in the
# changelog, and from 1.x on after v1.0.0-rc.1.
set -eu

script=$(cd "$(dirname "$0")/../.." && pwd)/.github/release-check.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
failed=0
fail() { echo "release-check-test: $*" >&2; failed=1; }

ssh-keygen -q -t ed25519 -N '' -C signer -f "$tmp/key"
git init -q --bare "$tmp/origin.git"
git clone -q "$tmp/origin.git" "$tmp/work" 2>/dev/null
cd "$tmp/work"
git config user.name signer
git config user.email signer@example.com
git config gpg.format ssh
git config user.signingkey "$tmp/key.pub"
mkdir .github
printf 'signer@example.com %s\n' "$(cat "$tmp/key.pub")" > .github/release-signers

# A commit whose changelog has the given versions' sections
commit() {
	: > CHANGELOG.md
	for v in "$@"; do printf '## [%s] - 2026-12-15\n' "$v" >> CHANGELOG.md; done
	git add -A
	git commit -q -m "$*"
	git push -q origin HEAD:main
}
tag() { git tag -s "$1" -m "$1" && git push -q origin "refs/tags/$1"; }
# The check as the Release workflow runs it: for the tag's commit, whatever job runs this test
check() { ( GITHUB_SHA=$(git rev-parse "refs/tags/$1^{commit}") && export GITHUB_SHA && "$script" "$1" ) > "$tmp/out" 2>&1; }
passes() { check "$1" || { fail "$1 is refused: $(grep '::error::' "$tmp/out")"; }; }
refused() {
	if check "$1"; then
		fail "$1 passes"
	elif ! grep -q "::error::$1 needs v1.0.0-rc.1 before it" "$tmp/out"; then
		fail "$1 is refused for another reason: $(grep '::error::' "$tmp/out")"
	fi
}

commit 0.6.0 1.0.0 1.0.0-rc.2 1.0.0-rc.1 1.1.0
early=$(git rev-parse HEAD)
tag v0.6.0
passes v0.6.0
tag v1.0.0
refused v1.0.0
tag v1.0.0-rc.2
refused v1.0.0-rc.2

commit 0.6.0 1.0.0 1.0.0-rc.2 1.0.0-rc.1 1.1.0 later
tag v1.0.0-rc.1
passes v1.0.0-rc.1

# A release whose commit is before 1.0.0-rc.1's
git tag -d v1.0.0 > /dev/null
git push -q origin :refs/tags/v1.0.0
git tag -s v1.0.0 -m v1.0.0 "$early"
git push -q origin refs/tags/v1.0.0
refused v1.0.0

commit 0.6.0 1.0.0 1.0.0-rc.2 1.0.0-rc.1 1.1.0 latest
tag v1.1.0
passes v1.1.0

exit $failed
