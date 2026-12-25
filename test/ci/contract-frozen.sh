#!/bin/sh
# test/contract/1.0 is what 1.0 promises. Until v1.0.0 it's held to the last v1.0.0-rc.N: it may still
# change between candidates, so a difference is printed, and passes; the release check refuses a v1.0.0 whose
# folder isn't its last candidate's. From v1.0.0 on it's never edited: every file there is as that tag has
# it, and none is added or removed, but for security-exceptions.txt, which only gains lines at its end.
# Each later release that adds something has its own folder, test/contract/X.Y.Z, held to vX.Y.Z's tag the
# same way, exceptions aside.
#
#   contract-frozen.sh [candidate TAG]
#
# candidate TAG: for a release's tag, its folder against the candidate's before it: v1.0.0 must have its last
# candidate's folder, and a later candidate's differences are printed.
# A checkout without the tags is an error: nothing would be held to anything.
set -eu

[ -n "${CONTRACT_REPO:-}" ] || CONTRACT_REPO=$(dirname "$0")/../..
cd "$CONTRACT_REPO"

contracts=test/contract
fail() { echo "contract-frozen: $*" >&2; exit 1; }

if [ "$(git rev-parse --is-shallow-repository)" = true ]; then
	fail "a shallow checkout, which may not have the tags: fetch the whole history, and the tags"
fi

# The last candidate of 1.0.0, or the last before a given one
last_candidate() {
	git tag --list 'v1.0.0-rc.*' | sed -n 's/^v1\.0\.0-rc\.\([0-9][0-9]*\)$/\1/p' | sort -n |
		awk -v before="${1:-}" 'before == "" || $1 < before { n = $1 } END { if (n != "") print "v1.0.0-rc." n }'
}

has() { git rev-parse -q --verify "refs/tags/$1^{commit}" >/dev/null; }

if [ "${1:-}" = candidate ]; then
	tag=${2:?the tag}
	has "$tag" || fail "no tag $tag"

	case $tag in
	v1.0.0) before=$(last_candidate) ;;
	v1.0.0-rc.*) before=$(last_candidate "${tag##*.}") ;;
	*) exit 0 ;;
	esac

	if [ -z "$before" ]; then
		[ "$tag" = v1.0.0 ] && fail "v1.0.0 has no candidate"
		echo "contract-frozen: $tag is 1.0.0's first candidate"
		exit 0
	fi

	if git diff --quiet "$before" "$tag" -- "$contracts/1.0"; then
		echo "contract-frozen: $tag has the $contracts/1.0 of $before"
		exit 0
	fi

	echo "contract-frozen: what $contracts/1.0 has at $tag, and hadn't at $before:"
	git --no-pager diff "$before" "$tag" -- "$contracts/1.0"
	[ "$tag" != v1.0.0 ] || fail "v1.0.0 doesn't have the $contracts/1.0 of its last candidate, $before: release another candidate first"
	exit 0
fi

failed=0

# held FOLDER TAG [EXCEPTIONS]: every file but the exceptions as the tag has it, none added or removed
held() {
	changed=$(git diff --name-status "$2" -- "$1" ${3:+":(exclude)$3"})
	untracked=$(git ls-files --others --exclude-standard -- "$1")

	if [ -n "$changed$untracked" ]; then
		printf 'contract-frozen: %s differs from %s, and is never edited:\n%s\n%s\n' "$1" "$2" "$changed" "$untracked" >&2
		failed=1
	fi
}

if has v1.0.0; then
	exceptions=$contracts/1.0/security-exceptions.txt
	held "$contracts/1.0" v1.0.0 "$exceptions"

	# The exceptions: the tag's lines, then only lines added
	was=$(git show "v1.0.0:$exceptions")
	lines=$(printf '%s\n' "$was" | wc -l)
	if [ "$(head -n "$lines" "$exceptions")" != "$was" ]; then
		echo "contract-frozen: $exceptions changed lines it had at v1.0.0; rows are only added at its end" >&2
		failed=1
	fi
else
	candidate=$(last_candidate)
	[ -n "$candidate" ] || fail "neither v1.0.0 nor a candidate of it is tagged here: fetch the tags"

	if git diff --quiet "$candidate" -- "$contracts/1.0"; then
		echo "contract-frozen: $contracts/1.0 is as $candidate has it"
	else
		echo "contract-frozen: 1.0.0 isn't released: $contracts/1.0 may change, and differs from $candidate:"
		git --no-pager diff --stat "$candidate" -- "$contracts/1.0"
	fi
fi

# Later releases' own additions, each once its tag is there; and none gone that a release had
for folder in "$contracts"/*/; do
	version=$(basename "$folder")
	case $version in
	1.0) ;;
	[0-9]*.[0-9]*.[0-9]*)
		if has "v$version"; then
			held "$contracts/$version" "v$version"
		fi
		;;
	*)
		echo "contract-frozen: $contracts/$version isn't a release's folder: 1.0, or X.Y.Z" >&2
		failed=1
		;;
	esac
done

for tag in $(git tag --list 'v[0-9]*.[0-9]*.[0-9]*' | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' || true); do
	if [ "$tag" != v1.0.0 ] && git cat-file -e "$tag:$contracts/${tag#v}" 2>/dev/null && [ ! -d "$contracts/${tag#v}" ]; then
		echo "contract-frozen: $contracts/${tag#v}, which $tag has, is gone" >&2
		failed=1
	fi
done

exit "$failed"
