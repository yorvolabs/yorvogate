#!/bin/sh
# Tests release-check.sh's tags on a made-up repository: signed by a made-up signer, on main or on
# their own release/X.Y, in the changelog, and 1.0.0's candidates, 1.0.0 and later releases in
# their order.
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
# The check as the Release workflow runs it: for the tag's commit, whatever job runs this test, with
# the branch it finds written to its own output
check() {
	: > "$tmp/output"
	( GITHUB_SHA=$(git rev-parse "refs/tags/$1^{commit}") && GITHUB_OUTPUT=$tmp/output && export GITHUB_SHA GITHUB_OUTPUT && "$script" "$1" ) > "$tmp/out" 2>&1
}
# passes tag [branch]: released, from that branch (main by default)
passes() {
	if ! check "$1"; then
		fail "$1 is refused: $(grep '::error::' "$tmp/out")"
	elif [ "$(cat "$tmp/output")" != "branch=${2:-main}" ]; then
		fail "$1 is released from '$(cat "$tmp/output")', not branch=${2:-main}"
	fi
}
# refused tag [error]: refused with that error (needing 1.0.0-rc.1 by default)
refused() {
	if check "$1"; then
		fail "$1 passes"
	elif ! grep -qF "::error::${2:-$1 needs v1.0.0-rc.1 before it}" "$tmp/out"; then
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
tag v1.1.0
refused v1.1.0 "v1.1.0 needs v1.0.0 before it"
git tag -d v1.1.0 > /dev/null
git push -q origin :refs/tags/v1.1.0
git tag -s v1.0.0 -m v1.0.0 "$early"
git push -q origin refs/tags/v1.0.0
refused v1.0.0

# A 1.0.0 whose contract isn't its last candidate's, then one whose contract is
git tag -d v1.0.0 v1.0.0-rc.2 > /dev/null
git push -q origin :refs/tags/v1.0.0 :refs/tags/v1.0.0-rc.2
mkdir -p test/contract/1.0
echo a.code > test/contract/1.0/codes.txt
commit 0.6.0 1.0.0 1.0.0-rc.2 1.0.0-rc.1 1.1.0 contract
tag v1.0.0
refused v1.0.0 "v1.0.0 doesn't have 1.0's contract as its last candidate has it"
git tag -d v1.0.0 > /dev/null
git push -q origin :refs/tags/v1.0.0
tag v1.0.0-rc.2
passes v1.0.0-rc.2
if ! grep -qF '+a.code' "$tmp/out"; then fail "v1.0.0-rc.2's contract, changed since the candidate before, isn't printed"; fi
tag v1.0.0
passes v1.0.0

commit 0.6.0 1.0.0 1.0.0-rc.2 1.0.0-rc.1 1.1.0 latest
tag v1.1.0
passes v1.1.0

# A signed tag pushed again under another version's name, which its commit's changelog has. Its message
# claims that name too.
commit 0.6.0 1.0.0 1.0.0-rc.2 1.0.0-rc.1 1.1.0 1.2.0 renamed
git tag -s v1.0.0-rc.3 -m 'tag v1.2.0'
git update-ref refs/tags/v1.2.0 "$(git rev-parse refs/tags/v1.0.0-rc.3)"
git push -q origin refs/tags/v1.2.0
refused v1.2.0 "The tag object under v1.2.0 was made as v1.0.0-rc.3: a release's tag is signed under its own name."

# A maintenance branch from 0.6.0: its own 0.6.x is released from it, nothing else is
git switch -q -c release/0.6 v0.6.0
printf '## [0.6.1] - 2026-12-16\n## [0.6.1-rc.1] - 2026-12-16\n## [1.1.1] - 2026-12-16\n## [0.7.0] - 2026-12-16\n' > CHANGELOG.md
git commit -q -am 0.6.1
git push -q origin HEAD:release/0.6
tag v0.6.1
passes v0.6.1 release/0.6
tag v0.6.1-rc.1
passes v0.6.1-rc.1 release/0.6
tag v1.1.1
refused v1.1.1 "The tag's commit $(git rev-parse HEAD) isn't on main, where v1.1.1 is released from."
tag v0.7.0
refused v0.7.0 "The tag's commit $(git rev-parse HEAD) isn't on main, where v0.7.0 is released from."

# A commit on no branch of origin
git commit -q --allow-empty -m loose
tag v0.6.2
refused v0.6.2 "The tag's commit $(git rev-parse HEAD) isn't on release/0.6, where v0.6.2 is released from."

# Once release/0.6 exists, a 0.6.x on main is main's newer code under 0.6's number
git switch -q main
commit 0.6.0 0.6.3 1.0.0 1.0.0-rc.2 1.0.0-rc.1 1.1.0 newest
tag v0.6.3
refused v0.6.3 "The tag's commit $(git rev-parse HEAD) isn't on release/0.6, where v0.6.3 is released from."

# A failure asking origin for the branch fails the check: it never means main
mkdir "$tmp/bin"
real=$(command -v git)
# shellcheck disable=SC2016 # the wrapper's own $1 and $@, not this script's
printf '#!/bin/sh\n[ "$1" = ls-remote ] && exit 128\nexec %s "$@"\n' "$real" > "$tmp/bin/git"
chmod +x "$tmp/bin/git"
PATH=$tmp/bin:$PATH refused v0.6.0 "Whether origin has release/0.6 couldn't be checked (git ls-remote: 128)."

exit $failed
