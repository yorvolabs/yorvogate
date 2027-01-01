<img src="docs/images/header.png" alt="YorvoGate: a policy gate for the Docker API. Open source, Apache-2.0, by YorvoLabs." width="1280">

Access to the Docker API is root on the machine: whoever can create a container can create one that mounts `/`, runs privileged, or joins the host's namespaces. Proxies that filter by path (allow "containers", deny "swarm") don't change that, since every escape is in the body of a request they allow. YorvoGate reads every request, its body included, the way Docker reads it, forwards the very value it checked, and lets through only what its policy allows, **per client**: a client can be limited to its own containers, volumes, networks and images, created only in ways that can't reach the host. Other proxies read bodies and keep owners apart too; [how YorvoGate compares](docs/comparison.md) names them, and what YorvoGate does differently.

> **Status:** 0.5.4 ([changelog](CHANGELOG.md)), certified for Docker Engine 29 ([support](SUPPORT.md#docker-engine)). 0.5.4 fixes security flaws in 0.5.3 and earlier ([image loads](https://github.com/yorvolabs/yorvogate/security/advisories/GHSA-m328-8jcm-xfv6), [network addresses](https://github.com/yorvolabs/yorvogate/security/advisories/GHSA-9c7v-w287-hxv6)): update to it. Two kinds of request a scope could send to 0.5.3 are refused ([its notes](CHANGELOG.md#054---2026-12-30)). 0.5.3 refuses two kinds that 0.5.2 allows ([its notes](CHANGELOG.md#053---2026-12-18)). 0.5.2 fixed security flaws in 0.5.1 and earlier ([advisory](https://github.com/yorvolabs/yorvogate/security/advisories/GHSA-5fx9-6wcq-2fmp)). 0.5.1 fixed security flaws in 0.5.0 ([advisory](https://github.com/yorvolabs/yorvogate/security/advisories/GHSA-4qjq-q5mg-84g8)). Two of 0.5.0's changes are breaking: add `"version": 1` to every scope file and run its `yorvogate check` before you update from 0.4.0. 0.4.0 fixed security flaws in 0.3.0, with three breaking changes of its own: from 0.3.0, read [its notes](CHANGELOG.md#040---2026-11-24) too. 0.3.0 fixed security flaws in 0.2.2, with breaking changes of its own: from 0.2.x, read [its notes](CHANGELOG.md#030---2026-11-12) too. 0.2.0 fixed security flaws in 0.1.0: from 0.1.0, [migrate](docs/configuration.md#migrating-from-010) a scope file's `containers` to `builders` first. What it does: trusted listeners (endpoint allowlists, over a unix socket, TLS or mTLS), and scoped listeners with authenticated scopes (by token, client certificate, or each on a socket of its own, optionally bound to a peer user) and their rules for containers, exec, networks and egress, volumes, images (image archives' names and content checked before they're loaded), pulls (registries and platforms) and rootless BuildKit builders; real Docker Compose runs through it, builds included. Each scope's requests, connections and image loads are bounded, so one can't starve the others. Refusals carry a reason code and what the policy would allow, for programs and agents; metrics, health and readiness are on an admin listener; the configuration reloads on `SIGHUP`, and a stop drains. A request just outside a listener's policy can be [asked of a person](docs/configuration.md#asking-a-person), who approves exactly that request, and a scope can [expire](docs/configuration.md#expiring-a-scope), its objects [removed](docs/configuration.md#removal-at-expiry). Tested by fuzzing, mutation testing, a parser-differential suite against Docker's own API code, CodeQL, agent escape scenarios, a load test of one scope beside a flooding one, and a conformance suite against a real Docker in CI, on both image stores and a CIS-hardened daemon; its overhead is [measured and published](docs/performance.md).

## How it works

```
orchestrator ─── trusted listener ───┐
                                     ├── YorvoGate ── Docker's socket
a scope's client ─ scoped listener ──┘
  (a token, its own socket, or a client certificate)
```

- **Trusted listeners** allow groups of endpoints, each for reading or writing, like a path filter. They're for a client that's trusted anyway (an orchestrator's own operations).
- **Scoped listeners** act for one scope per request. Each request names its scope and proves it with one of the scope's tokens (`X-YorvoGate-Scope`, `X-YorvoGate-Token`: the Docker CLI and Compose send them from `config.json`'s `HttpHeaders`), on a unix address optionally only from the users the scope lists ([peer users](docs/configuration.md#peer-users)); or each scope has a unix socket of its own and needs neither (that's how to [give an AI agent Docker](docs/agents.md) without giving it the host); or, on an mTLS listener, its client certificate is the scope ([TLS and client certificates](docs/configuration.md#tls-and-client-certificates)). Off loopback, a TCP listener needs mTLS. A scope owns what carries its owner label; what it creates must carry that label and start with its name prefixes, and every body is checked against the listener's rules.
- **Read the way Docker reads it.** Bodies are decoded into the Docker Engine's own API types, with unknown fields refused, then re-encoded: what was checked is exactly what Docker gets, whatever the keys' case or duplicates. A scope's parameters are the query that was checked, and only those listed for the endpoint: any other is refused. Form bodies, which Docker would read over the query, are refused too, and Docker gets only the headers YorvoGate lists, with YorvoGate's `Content-Type`, never the client's. Paths must be canonical and carry an API version YorvoGate knows (1.44 to 1.57); an endpoint it doesn't know is refused, so a newer Docker's new endpoints stay closed until they're reviewed.
- **Fail-closed and said:** every refusal is a Docker-style error (`{"message": "yorvogate: …"}`) that clients show, with a reason code and, for each problem, where it is and what the policy would allow there ([what a refusal says](docs/configuration.md#what-a-refusal-says)), so a program or an agent can fix its request. Every decision is logged as JSON, with a request ID.
- **What it costs:** [measured and published](docs/performance.md) for each release, through the gate and straight to Docker on the same machine, and from 1 to 10,000 scopes. Every pull request is checked against it.

## Installing

The image, `ghcr.io/yorvolabs/yorvogate`, for x86_64 and arm64: the static binary on distroless, as a user without privileges. It reaches Docker's socket through the socket's group:

```yaml
services:
  yorvogate:
    image: ghcr.io/yorvolabs/yorvogate:0.5.4   # better: by its digest, from the release notes
    group_add: ["${DOCKER_GID}", "2000", "2001"]  # Docker's socket's group (stat -c %g /var/run/docker.sock), and its sockets' groups
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - ./yorvogate.yaml:/etc/yorvogate/yorvogate.yaml:ro
      - ./scopes:/etc/yorvogate/scopes:ro
      - /run/yorvogate:/run/yorvogate           # its sockets, for the host's clients
      - yorvogate-state:/var/lib/yorvogate     # its state file

volumes:
  yorvogate-state:
```

`/run/yorvogate` is a folder YorvoGate's user (65532) can write, on the host: `sudo install -d -o 65532 -g 65532 -m 0755 /run/yorvogate`.

Or a binary from the [releases](https://github.com/yorvolabs/yorvogate/releases) (Linux, x86_64 and arm64), with `SHA256SUMS` and its signature. Each release also carries the JSON Schemas of its [configuration and scope file formats](docs/configuration.md#formats-and-versions) and the [AppArmor profile](docs/configuration.md#builders) for rootless BuildKit builders, covered by the same checksums.

**Check what you install.** Each release is signed by this repository's release workflow, for its own tag (Sigstore, keyless). Check the signature names the version you install: a signature of another release (an older one, with its known flaws) doesn't check out.

```bash
version=0.5.4
cosign verify ghcr.io/yorvolabs/yorvogate:$version \
  --certificate-identity "https://github.com/yorvolabs/yorvogate/.github/workflows/release.yaml@refs/tags/v$version" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/yorvolabs/yorvogate/.github/workflows/release.yaml@refs/tags/v$version" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --check --ignore-missing SHA256SUMS
```

**What the image was built from.** It carries its SBOM and build provenance. The signed index lists them by their digests, so the signature covers them. Read them by the image's digest, which the release notes give, after checking that digest's signature:

```bash
digest=sha256:…   # from the release notes
cosign verify ghcr.io/yorvolabs/yorvogate@$digest \
  --certificate-identity "https://github.com/yorvolabs/yorvogate/.github/workflows/release.yaml@refs/tags/v$version" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

docker buildx imagetools inspect ghcr.io/yorvolabs/yorvogate@$digest --format '{{json .Provenance}}' | jq 'map_values(.SLSA | {
  builder: .runDetails.builder.id,
  source: .buildDefinition.externalParameters.request.root.request.args."vcs:source",
  revision: .buildDefinition.externalParameters.request.root.request.args."vcs:revision",
  version: .buildDefinition.externalParameters.request.args."build-arg:VERSION"})'
docker buildx imagetools inspect ghcr.io/yorvolabs/yorvogate@$digest --format '{{json .SBOM}}'
```

For each platform, `source` is `https://github.com/yorvolabs/yorvogate`, `revision` is the commit the tag names (`git rev-parse "v$version^{commit}"`), `version` is the version, and `builder` is a run of this repository's Actions. These are claims the release workflow signed: they're worth what the signature's identity check is worth (this workflow, at this tag), and they don't check the build independently. The reproducible binaries do that.

The binaries are reproducible: built from the tag (`make dist VERSION=$version` in the development container), they have the same checksums.

## Configuration

```yaml
version: 1
upstream: unix:///var/run/docker.sock

state_file: /var/lib/yorvogate/state.json

listeners:
  - name: orchestrator
    address: unix:///run/yorvogate/orchestrator.sock
    socket_group: "2000"
    mode: trusted
    allow: {system: read, containers: write, exec: write, images: write, networks: write, volumes: write}

  - name: tenants
    address: unix:///run/yorvogate/tenants.sock
    socket_group: "2001"
    mode: scoped
    scopes: /etc/yorvogate/scopes
```

Each listener's socket is its group's only: the orchestrator's (2000) and the tenants' clients' (2001). A trusted listener with `write` is full control of Docker, so keep it on a unix socket; on a network address it needs mTLS, and even then its clients are root-equivalent.

A scope is a file in the scoped listener's folder, written by your orchestrator (`/etc/yorvogate/scopes/jane.json`):

```json
{
  "version": 1,
  "token_sha256": "<the SHA-256 of the scope's token, as hex>",
  "owner": {"label": "com.docker.compose.project", "value": "jane"},
  "prefixes": ["jane-", "jane_"]
}
```

Scope files are read again every 2 seconds and on `SIGHUP`: adding or removing a scope needs no restart, and an orchestrator can wait for its write to be in effect with [scope status](docs/configuration.md#scope-status) instead of sleeping. `SIGHUP` also reloads the configuration: policies, limits and trusted listeners change without a restart ([reloading](docs/configuration.md#reloading-the-configuration)), and a stop gives requests and streams a grace to end ([stopping](docs/configuration.md#stopping)). [docs/configuration.md](docs/configuration.md) has every setting; [docs/threat-model.md](docs/threat-model.md) what YorvoGate holds and what it doesn't.

```bash
yorvogate check --config /etc/yorvogate/yorvogate.yaml   # the configuration and every scope file
yorvogate serve --config /etc/yorvogate/yorvogate.yaml
```

## Working on YorvoGate

See [CONTRIBUTING.md](CONTRIBUTING.md). Everything runs in Docker:

```bash
export HOST_UID=$(id -u) HOST_GID=$(id -g)
docker compose -f compose.dev.yaml run --rm go make check   # format, vet, staticcheck, tests (race), govulncheck, the differential suite
docker compose -f compose.dev.yaml run --rm go make build && test/conformance/run.sh   # against a real Docker
```

## Security

YorvoGate is security software: please report vulnerabilities privately, as [SECURITY.md](SECURITY.md) says, or by email to [security@yorvolabs.com](mailto:security@yorvolabs.com).

## Contact

Questions and anything else: [contact@yorvolabs.com](mailto:contact@yorvolabs.com).

## License

Apache License 2.0: see [LICENSE](LICENSE) and [NOTICE](NOTICE). Licensing questions: [contact@yorvolabs.com](mailto:contact@yorvolabs.com).
