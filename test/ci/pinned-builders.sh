#!/bin/sh
# The actions that set up a builder run an image of their own choice unless one is named (the newest
# BuildKit, a privileged QEMU installer): every workflow names BuildKit by one version and digest, and
# none sets up QEMU (the Dockerfile cross-compiles).
# Usage: test/ci/pinned-builders.sh [WORKFLOW...]   (.github/workflows by default)
set -eu

[ $# -gt 0 ] || set -- "$(dirname "$0")"/../../.github/workflows/*.y*ml

# Each step that sets up Buildx: its file, and the one image its driver-opts name ("-" for none)
builders=$(awk '
	function done() { if (step) print file, image; step = 0; image = "-" }
	FNR == 1 { done() }
	/^[[:space:]]*#/ { next }
	/^[[:space:]]*- / || /^  [^[:space:]]/ { done() }
	/uses:[[:space:]]*["\047]?docker\/setup-buildx-action@/ { step = 1; file = FILENAME }
	/^[[:space:]]*driver-opts:[[:space:]]*image=[^[:space:]]+[[:space:]]*$/ { image = $0; sub(/^[^=]*=/, "", image); sub(/[[:space:]]*$/, "", image) }
	END { done() }
' "$@")

failed=0
fail() { echo "::error::$*"; failed=1; }

[ -n "$builders" ] || fail "no workflow sets up Buildx: this check looks at nothing"

if unpinned=$(echo "$builders" | grep -Ev ' moby/buildkit:v[0-9]+\.[0-9]+\.[0-9]+@sha256:[0-9a-f]{64}$'); then
	fail "Buildx is set up without \"driver-opts: image=moby/buildkit:vX.Y.Z@sha256:...\": $unpinned"
fi

if [ "$(echo "$builders" | awk '{ print $2 }' | sort -u | wc -l)" -gt 1 ]; then
	fail "the workflows build with different BuildKits, so CI doesn't try the release's: $builders"
fi

if qemu=$(grep -nE '^[^#]*(docker/setup-qemu-action@|tonistiigi/binfmt)' /dev/null "$@"); then
	fail "QEMU's installer runs privileged, and nothing here needs it: $qemu"
fi

exit $failed
