#!/bin/sh
# An image built to an OCI archive has exactly the platforms named, each with an SBOM and provenance.
# Usage: test/ci/image-attested.sh ARCHIVE PLATFORM...
set -eu

archive=$1
shift

blob() { tar -xOf "$archive" "blobs/sha256/${1#sha256:}"; }

index=$(blob "$(tar -xOf "$archive" index.json | jq -r '.manifests[0].digest')")

got=$(echo "$index" | jq -r '.manifests[].platform | select(.os != "unknown") | "\(.os)/\(.architecture)"' | sort)
want=$(printf '%s\n' "$@" | sort)
[ "$got" = "$want" ] || { echo "::error::The image has the platforms $got, not $want"; exit 1; }

for platform in "$@"; do
	digest=$(echo "$index" | jq -r --arg p "$platform" '.manifests[] | select("\(.platform.os)/\(.platform.architecture)" == $p) | .digest')
	attestation=$(echo "$index" | jq -r --arg d "$digest" '.manifests[] | select(.annotations["vnd.docker.reference.digest"] == $d) | .digest')
	[ -n "$attestation" ] || { echo "::error::$platform has no attestations"; exit 1; }
	types=$(blob "$attestation" | jq -r '.layers[].annotations["in-toto.io/predicate-type"]')

	for type in https://spdx.dev/Document https://slsa.dev/provenance/; do
		echo "$types" | grep -qF "$type" || { echo "::error::$platform has no $type attestation: $types"; exit 1; }
	done

	echo "$platform: $digest, with its SBOM and provenance"
done
