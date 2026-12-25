#!/bin/sh
# Tests contract-frozen.sh on a made-up repository: before 1.0.0, after it, and after a later release.
set -eu

script=$(cd "$(dirname "$0")" && pwd)/contract-frozen.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
failed=0

git init -q "$tmp/repo"
cd "$tmp/repo"
git config user.name test
git config user.email test@example.com
git config commit.gpgsign false
git config tag.gpgsign false
CONTRACT_REPO=$tmp/repo
export CONTRACT_REPO

dir=test/contract/1.0
save() { git add -A && git commit -q --allow-empty -m "$1" && { [ -z "${2:-}" ] || git tag "$2"; }; }
passes() {
	what=$1; shift
	"$script" "$@" >"$tmp/out" 2>&1 || { echo "contract-frozen-test: $what: $(cat "$tmp/out")" >&2; failed=1; }
}
fails() {
	what=$1; says=$2; shift 2
	if "$script" "$@" >"$tmp/out" 2>&1; then
		echo "contract-frozen-test: $what passes" >&2; failed=1
	elif ! grep -qF -- "$says" "$tmp/out"; then
		echo "contract-frozen-test: $what fails for another reason: $(cat "$tmp/out")" >&2; failed=1
	fi
}
says() { grep -qF -- "$1" "$tmp/out" || { echo "contract-frozen-test: it doesn't say '$1': $(cat "$tmp/out")" >&2; failed=1; }; }
undo() { git reset -q --hard && git clean -qfd; }

mkdir -p "$dir"
echo a.code >"$dir/codes.txt"
printf '# rows\nold | row\n' >"$dir/security-exceptions.txt"
echo "# why" >test/contract/unfrozen.txt
save first
fails "no tag" "fetch the tags"

git tag v1.0.0-rc.1
passes "as the first candidate" && says "is as v1.0.0-rc.1 has it"
passes "the first candidate's release" candidate v1.0.0-rc.1

# Between candidates it may change, said
echo b.code >>"$dir/codes.txt"
passes "a change before 1.0.0" && says "differs from v1.0.0-rc.1"
save second v1.0.0-rc.2
passes "the second candidate's release" candidate v1.0.0-rc.2 && says "+b.code"
for n in 3 9 10; do git tag "v1.0.0-rc.$n"; done
echo c.code >>"$dir/codes.txt"
passes "a change after the tenth candidate" && says "differs from v1.0.0-rc.10"

# 1.0.0 has its last candidate's
save changed v1.0.0
fails "a 1.0.0 that isn't its last candidate" "release another candidate first" candidate v1.0.0
git tag -d v1.0.0 >/dev/null
git tag v1.0.0-rc.11
git tag v1.0.0
passes "a 1.0.0 that is" candidate v1.0.0
passes "as 1.0.0"

# From then on nothing changes, but for the exceptions' new rows
echo d.code >>"$dir/codes.txt"
fails "an edit after 1.0.0" "differs from v1.0.0" && undo
echo new >"$dir/new.txt"
fails "a file added after 1.0.0" "new.txt" && undo
rm "$dir/codes.txt"
fails "a file removed after 1.0.0" "codes.txt" && undo
echo 'new | row' >>"$dir/security-exceptions.txt"
passes "an exception added"
printf '# rows\nnew | row\nold | row\n' >"$dir/security-exceptions.txt"
fails "an exception put before 1.0.0's" "changed lines" && undo

# A later release's own folder
mkdir test/contract/1.1.0
echo e.code >test/contract/1.1.0/codes.txt
passes "a folder before its release"
save later v1.1.0
passes "a folder as its release has it"
echo f.code >>test/contract/1.1.0/codes.txt
fails "an edit of a later release's" "differs from v1.1.0" && undo
rm -r test/contract/1.1.0
fails "a later release's folder removed" "is gone" && undo
mkdir test/contract/next && echo x >test/contract/next/codes.txt
fails "a folder that's no release's" "isn't a release's folder" && undo

git clone -q --depth 1 "file://$tmp/repo" "$tmp/shallow"
CONTRACT_REPO=$tmp/shallow
fails "a shallow checkout" "shallow"

exit "$failed"
