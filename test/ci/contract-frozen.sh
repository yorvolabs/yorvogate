#!/bin/sh
# test/contract/1.0 is what 1.0 promised, written at 1.0.0-rc.1 and never edited in 1.x: from that
# tag on, every file there is as the tag has it, and none is added or removed, but for
# security-exceptions.txt, which only gains lines at its end. Before the tag, it says so and passes.
#
#   contract-frozen.sh [TAG]   TAG: v1.0.0-rc.1 by default (another, for this script's own test)
set -eu

cd "$(dirname "$0")/../.."
tag=${1:-v1.0.0-rc.1}
dir=test/contract/1.0
exceptions=$dir/security-exceptions.txt

if ! git rev-parse -q --verify "refs/tags/$tag" >/dev/null; then
	echo "contract-frozen: no tag $tag yet: $dir isn't frozen"
	exit 0
fi

failed=0

# Every file but the exceptions, as the tag has it, and no file added or removed
changed=$(git diff --name-status "$tag" -- "$dir" ":(exclude)$exceptions")
untracked=$(git ls-files --others --exclude-standard -- "$dir")
if [ -n "$changed$untracked" ]; then
	printf 'contract-frozen: %s differs from %s, and is never edited in 1.x:\n%s\n%s\n' "$dir" "$tag" "$changed" "$untracked" >&2
	failed=1
fi

# The exceptions: the tag's lines, then only lines added
was=$(git show "$tag:$exceptions")
lines=$(printf '%s\n' "$was" | wc -l)
if [ "$(head -n "$lines" "$exceptions")" != "$was" ]; then
	echo "contract-frozen: $exceptions changed lines it had at $tag; rows are only added at its end" >&2
	failed=1
fi

exit "$failed"
