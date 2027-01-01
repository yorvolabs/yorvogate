<img src="docs/images/header.png" alt="YorvoGate: a policy gate for the Docker API. Open source, Apache-2.0, by YorvoLabs." width="1280">

Access to the Docker API is root on the machine: whoever can create a container can create one that mounts `/`, runs privileged, or joins the host's namespaces. Proxies that filter by path (allow "containers", deny "swarm") don't change that, since every escape is in the body of a request they allow. YorvoGate reads every request, its body included, the way Docker reads it, forwards the very value it checked, and lets through only what its policy allows, **per client**: a client can be limited to its own containers, volumes, networks and images, created only in ways that can't reach the host. Other proxies read bodies and keep owners apart too; [how YorvoGate compares](docs/comparison.md) names them, and what YorvoGate does differently.

> **Status:** 1.0.0 ([release notes](https://github.com/yorvolabs/yorvogate/releases/tag/v1.0.0), [changelog](CHANGELOG.md)), certified for Docker Engine 29 ([support](SUPPORT.md#docker-engine)). Every 1.x keeps its formats and answers ([compatibility](docs/compatibility.md)). It refuses requests, configurations and scope files that 0.5.4 takes: from 0.5.x, read [its notes](CHANGELOG.md#100---2027-01-02) before you update. 0.5 reaches its end of life on 2 March 2027 ([supported versions](SECURITY.md#supported-versions)). 0.5.4 fixed security flaws in 0.5.3 and earlier ([image loads](https://github.com/yorvolabs/yorvogate/security/advisories/GHSA-m328-8jcm-xfv6), [network addresses](https://github.com/yorvolabs/yorvogate/security/advisories/GHSA-9c7v-w287-hxv6)). 0.5.2 fixed security flaws in 0.5.1 and earlier ([advisory](https://github.com/yorvolabs/yorvogate/security/advisories/GHSA-5fx9-6wcq-2fmp)). 0.5.1 fixed security flaws in 0.5.0 ([advisory](https://github.com/yorvolabs/yorvogate/security/advisories/GHSA-4qjq-q5mg-84g8)). Two of 0.5.0's changes are breaking: add `"version": 1` to every scope file and run its `yorvogate check` before you update from 0.4.0. 0.4.0 fixed security flaws in 0.3.0, with three breaking changes of its own: from 0.3.0, read [its notes](CHANGELOG.md#040---2026-11-24) too. 0.3.0 fixed security flaws in 0.2.2, with breaking changes of its own: from 0.2.x, read [its notes](CHANGELOG.md#030---2026-11-12) too. 0.2.0 fixed security flaws in 0.1.0: from 0.1.0, [migrate](docs/configuration.md#migrating-from-010) a scope file's `containers` to `builders` first. What it does: trusted listeners (endpoint allowlists, over a unix socket, TLS or mTLS), and scoped listeners with authenticated scopes (by token, client certificate, or each on a socket of its own, optionally bound to a peer user) and their rules for containers, exec, networks and egress, volumes, images (image archives' names and content checked before they're loaded), pulls (registries and platforms) and rootless BuildKit builders; real Docker Compose runs through it, builds included. Each scope's requests, connections and image loads are bounded, so one can't starve the others. Refusals carry a reason code and what the policy would allow, for programs and agents; metrics, health and readiness are on an admin listener; the configuration reloads on `SIGHUP`, and a stop drains. A request just outside a listener's policy can be [asked of a person](docs/configuration.md#asking-a-person), who approves exactly that request, and a scope can [expire](docs/configuration.md#expiring-a-scope), its objects [removed](docs/configuration.md#removal-at-expiry). Tested by fuzzing, mutation testing, a parser-differential suite against Docker's own API code, CodeQL, agent escape scenarios, a load test of one scope beside a flooding one, and a conformance suite against a real Docker in CI, on both image stores and a CIS-hardened daemon; its overhead is [measured and published](docs/performance.md).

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

**[The install guide](docs/installation.md)** goes from the signature to a client that works, with one request that's allowed and one that's refused. In short:

- **The image,** `ghcr.io/yorvolabs/yorvogate:1.0.0`, for x86_64 and arm64: the static binary on distroless, as a user without privileges (65532). It reaches Docker's socket through the socket's group. Run it by its digest.
- **Or a binary** from the [releases](https://github.com/yorvolabs/yorvogate/releases) (Linux, x86_64 and arm64), with `SHA256SUMS` and its signature. Each release also carries the JSON Schemas of its [configuration and scope file formats](docs/configuration.md#formats-and-versions) (from 1.0, every 1.x reads 1.0's: [compatibility](docs/compatibility.md)) and the [AppArmor profile](docs/configuration.md#builders) for rootless BuildKit builders, covered by the same checksums.
- **Check what you install.** Each release is signed by this repository's release workflow, for its own tag (Sigstore, keyless), and [the guide](docs/installation.md#1-check-the-signature) shows how to check it. The image carries its [SBOM and build provenance](docs/installation.md#what-the-image-was-built-from), and the binaries are reproducible.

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
