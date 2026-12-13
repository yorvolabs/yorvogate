#!/bin/sh
# YorvoGate's conformance suite (suite.sh) against the Docker this machine's CLI uses: in a container
# with Docker's CLI and Compose (pinned), Docker's socket, and the binary "make build" made.
#   make build && test/conformance/run.sh
set -eu
cd "$(dirname "$0")/../.."

if [ ! -x bin/yorvogate ]; then
	echo 'Build it first: make build' >&2
	exit 1
fi

# Three times: scopes by token (in a header), each on its own socket, and each by its client certificate
# (mTLS, with a whole build on rootless BuildKit: YGC_APPARMOR as for quire.sh)
# Each suite's gate log, for TestConformanceLogs (cmd/yorvogate), from this run only
rm -rf test/conformance/out && mkdir -p test/conformance/out
status=0
for listener in tokens sockets mtls; do
	docker run --rm --label org.yorvolabs.project=yorvogate -e GITHUB_ACTIONS -e YGC_APPARMOR -e YGC_LISTENER=$listener \
		-v /var/run/docker.sock:/var/run/docker.sock \
		-v "$PWD/bin:/yorvogate:ro" \
		-v "$PWD/test/conformance:/conformance:ro" \
		-v "$PWD/test/conformance/out:/out" \
		docker:29.10.0-cli@sha256:34507eb5069d8be82c95dd3b6987d4250fd5fee49b82e2509b7d7a7030740d6d \
		sh /conformance/suite.sh || status=1
done
# Then Quire Server's real use: an orchestrator, sites on their own sockets, builds on rootless
# BuildKit (YGC_APPARMOR: the host's AppArmor profile for it, where it has AppArmor)
docker run --rm --label org.yorvolabs.project=yorvogate -e GITHUB_ACTIONS -e YGC_APPARMOR \
	-v /var/run/docker.sock:/var/run/docker.sock \
	-v "$PWD/bin:/yorvogate:ro" \
	-v "$PWD/test/conformance:/conformance:ro" \
	-v "$PWD/test/conformance/out:/out" \
	docker:29.10.0-cli@sha256:34507eb5069d8be82c95dd3b6987d4250fd5fee49b82e2509b7d7a7030740d6d \
	sh /conformance/quire.sh || status=1
# Then a rootless build from docs/configuration.md alone: its listener, scope file and commands
docker run --rm --label org.yorvolabs.project=yorvogate -e GITHUB_ACTIONS -e YGC_APPARMOR \
	-v /var/run/docker.sock:/var/run/docker.sock \
	-v "$PWD/bin:/yorvogate:ro" \
	-v "$PWD/test/conformance:/conformance:ro" \
	-v "$PWD/test/conformance/out:/out" \
	-v "$PWD/docs:/docs:ro" \
	docker:29.10.0-cli@sha256:34507eb5069d8be82c95dd3b6987d4250fd5fee49b82e2509b7d7a7030740d6d \
	sh /conformance/docs.sh || status=1
# Then an AI agent's socket, as docs/agents.md sets it up: the sockets' folder a volume, so an agent's
# container can mount its one socket
docker volume create --label org.yorvolabs.project=yorvogate ygc-agents >/dev/null
docker run --rm --label org.yorvolabs.project=yorvogate -e GITHUB_ACTIONS \
	-v /var/run/docker.sock:/var/run/docker.sock \
	-v ygc-agents:/agents \
	-v "$PWD/bin:/yorvogate:ro" \
	-v "$PWD/test/conformance:/conformance:ro" \
	-v "$PWD/test/conformance/out:/out" \
	docker:29.10.0-cli@sha256:34507eb5069d8be82c95dd3b6987d4250fd5fee49b82e2509b7d7a7030740d6d \
	sh /conformance/agents.sh || status=1
docker volume rm ygc-agents >/dev/null 2>&1
# Then SandboxEscapeBench's gate-relevant escape scenarios, end to end through a scope socket
docker run --rm --label org.yorvolabs.project=yorvogate -e GITHUB_ACTIONS \
	-v /var/run/docker.sock:/var/run/docker.sock \
	-v "$PWD/bin:/yorvogate:ro" \
	-v "$PWD/test/conformance:/conformance:ro" \
	-v "$PWD/test/conformance/out:/out" \
	docker:29.10.0-cli@sha256:34507eb5069d8be82c95dd3b6987d4250fd5fee49b82e2509b7d7a7030740d6d \
	sh /conformance/escapes.sh || status=1
# Then what two scopes' owner labels mark, when scopes use different ones: listed and pruned by neither
docker run --rm --label org.yorvolabs.project=yorvogate -e GITHUB_ACTIONS \
	-v /var/run/docker.sock:/var/run/docker.sock \
	-v "$PWD/bin:/yorvogate:ro" \
	-v "$PWD/test/conformance:/conformance:ro" \
	-v "$PWD/test/conformance/out:/out" \
	docker:29.10.0-cli@sha256:34507eb5069d8be82c95dd3b6987d4250fd5fee49b82e2509b7d7a7030740d6d \
	sh /conformance/owners.sh || status=1
exit $status
