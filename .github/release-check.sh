#!/bin/sh
# Whether a version tag may be released: a release tag's form (vX.Y.Z or vX.Y.Z-rc.N), annotated and
# signed by a key in .github/release-signers as main lists them (a tag's own commit can't add its
# signer), on its own maintenance branch (release/X.Y for vX.Y.*) once it exists, on main until then, after
# v1.0.0-rc.1 (1.0.0 and its candidates) or v1.0.0 (every later release), with the contract its candidate had
# (1.0.0 itself), and the changelog's section for its version. Whether CI passed on it, on
# that branch, is the Release workflow's next step: the branch goes to $GITHUB_OUTPUT as branch=.
# Usage: .github/release-check.sh v0.4.0
set -eu

tag=$1

if ! echo "$tag" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?$'; then
	echo "::error::$tag isn't a release tag: vX.Y.Z or vX.Y.Z-rc.N, nothing else (other tags go under a namespace, never v)."
	exit 1
fi

signers=$(mktemp)
trap 'rm -f "$signers"' EXIT
git show origin/main:.github/release-signers >"$signers"

if ! grep -Eqv '^(#|[[:space:]]*$)' "$signers"; then
	echo "::error::.github/release-signers on main lists no key: no tag can be released until the maintainer's is added."
	exit 1
fi

# The tag object itself, which a checkout may not have fetched
git fetch --quiet --no-tags --force origin "refs/tags/$tag:refs/tags/$tag"

if [ "$(git cat-file -t "refs/tags/$tag")" != tag ]; then
	echo "::error::The tag $tag isn't annotated, so it isn't signed: make it with git tag -s."
	exit 1
fi

# The name it was signed under: a signed tag pushed again under another version's name keeps its
# signature, which says nothing of the ref
named=$(git cat-file tag "refs/tags/$tag" | sed -n '/^$/q;s/^tag //p')
if [ "$named" != "$tag" ]; then
	echo "::error::The tag object under $tag was made as $named: a release's tag is signed under its own name."
	exit 1
fi

if ! git -c gpg.format=ssh -c gpg.ssh.allowedSignersFile="$signers" tag -v "$tag"; then
	echo "::error::The tag $tag isn't signed by a key in .github/release-signers."
	exit 1
fi

commit=$(git rev-parse "refs/tags/$tag^{commit}")

# The commit this run was started for (the tag moved since, and a newer run has it)
if [ -n "${GITHUB_SHA:-}" ] && [ "$commit" != "$GITHUB_SHA" ]; then
	echo "::error::The tag $tag is now on $commit, not on $GITHUB_SHA, which this run was started for: a newer run releases it, if it may be."
	exit 1
fi

# The maintenance branch of the tag's own X.Y once it exists, and main until then: a vX.Y.* on main
# after release/X.Y was made would be main's newer code under X.Y's number, and a commit of
# release/0.5 is never 1.0.1
line=$(echo "$tag" | sed -E 's/^v([0-9]+\.[0-9]+)\..*/\1/')
# (an error asking whether it exists fails the check: it never means main)
status=0
git ls-remote --exit-code --heads origin "release/$line" >/dev/null || status=$?

case $status in
0)
	branch=release/$line
	git fetch --quiet --no-tags --force origin "refs/heads/$branch:refs/remotes/origin/$branch"
	;;
2) branch=main ;;
*)
	echo "::error::Whether origin has release/$line couldn't be checked (git ls-remote: $status)."
	exit 1
	;;
esac

if ! git merge-base --is-ancestor "$commit" "origin/$branch"; then
	echo "::error::The tag's commit $commit isn't on $branch, where $tag is released from."
	exit 1
fi

# test/contract/1.0 is held to 1.0.0's last candidate until 1.0.0, and to 1.0.0 from then on
# (test/ci/contract-frozen.sh): a release must come after the tag it's held to
case $tag in
v0.* | v1.0.0-rc.1) needs= ;;
v1.0.0 | v1.0.0-rc.*) needs=v1.0.0-rc.1 ;;
*) needs=v1.0.0 ;;
esac

if [ -n "$needs" ]; then
	if ! git fetch --quiet --no-tags --force origin "refs/tags/$needs:refs/tags/$needs" ||
		! git merge-base --is-ancestor "refs/tags/$needs^{commit}" "$commit"; then
		echo "::error::$tag needs $needs before it, on its commit's history: 1.0's contract is held to that tag."
		exit 1
	fi
fi

# What the contract changes since the candidate before is in the run's summary, for whoever approves the
# release; and v1.0.0 changes nothing of its last candidate's
case $tag in
v1.0.0 | v1.0.0-rc.*)
	git fetch --quiet --no-tags --force origin "refs/tags/v1.0.0-rc.*:refs/tags/v1.0.0-rc.*"

	status=0
	difference=$(CONTRACT_REPO=$PWD "$(dirname "$0")/../test/ci/contract-frozen.sh" candidate "$tag" 2>&1) || status=$?
	printf '%s\n' "$difference"

	if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
		printf '%s\n' '~~~~diff' "$difference" '~~~~' >>"$GITHUB_STEP_SUMMARY"
	fi

	if [ "$status" -ne 0 ]; then
		echo "::error::$tag doesn't have 1.0's contract as its last candidate has it: release another candidate first."
		exit 1
	fi
	;;
esac

version=${tag#v}

if ! git show "$commit:CHANGELOG.md" | grep -q "^## \[$version\] - [0-9]\{4\}-[0-9]\{2\}-[0-9]\{2\}\$"; then
	echo "::error::CHANGELOG.md has no section for $version: move [Unreleased] under it, as \"## [$version] - YYYY-MM-DD\", before tagging."
	exit 1
fi

echo "$tag: on $branch"

if [ -n "${GITHUB_OUTPUT:-}" ]; then
	echo "branch=$branch" >>"$GITHUB_OUTPUT"
fi
