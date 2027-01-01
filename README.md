<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/header-dark.png">
    <img src="docs/images/header-light.png" width="1280" alt="YorvoGate: give every client Docker, none of them the host. Open source, Apache-2.0, by YorvoLabs. The same gate twice: raised, a hello-world container is allowed; down, the same request with --volume /:/host is refused.">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/yorvolabs/yorvogate/releases"><img src="https://img.shields.io/github/v/release/yorvolabs/yorvogate?label=release&labelColor=%230E1116&color=%235EE0C8" alt="Latest release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-%235EE0C8?labelColor=%230E1116" alt="License: Apache-2.0"></a>
  <a href="SUPPORT.md#docker-engine"><img src="https://img.shields.io/badge/Docker%20Engine-29-%235EE0C8?labelColor=%230E1116" alt="Certified for Docker Engine 29"></a>
</p>

<p align="center">
  <a href="#quick-start"><b>Quick start</b></a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#who-its-for">Who it's for</a> ·
  <a href="#what-it-doesnt-do">What it doesn't do</a> ·
  <a href="#documentation">Documentation</a>
</p>

YorvoGate is a policy gate for the Docker API. It stands between Docker and the programs that use it, and can give each one a Docker that works, limited to its own containers, networks, volumes and images. For each client you don't trust, it checks what every request asks for, inside the body too, and refuses any that would reach the machine or another client.

> **Status:** 1.0.0, stable. Every 1.x release keeps its formats and answers ([compatibility](docs/compatibility.md)). Updating from an earlier version? Read [Upgrading](docs/upgrading.md) first.

## Why a path filter isn't enough

Access to Docker's socket is root on the machine: whoever can create a container can create one that mounts `/`. A proxy that filters by path doesn't change that. It allows "create a container" or it doesn't, and the dangerous part is inside the request.

YorvoGate reads the inside. Here is the same command twice, from a client named `jane`:

```console
$ docker run --rm --name jane-hello --network none \
    --label com.docker.compose.project=jane hello-world
Hello from Docker!

$ docker run --rm --name jane-hello --network none \
    --label com.docker.compose.project=jane --volume /:/host hello-world
docker: Error response from daemon: yorvogate: container.create jane-hello: Binds "/:/host": only named volumes of its own, never a host path
```

The second command never reached Docker, and `jane` was told why: only named volumes of its own, never a host path.

| | A path filter | YorvoGate, for a scoped client |
|---|---|---|
| **Decides on** | The method and the path | The whole request: path, query, headers and body |
| **A privileged container, a host path, the host's namespaces** | Allowed with any other container | Refused |
| **Other clients' containers** | Visible, and can be removed | Answered as if they didn't exist |
| **A field or endpoint a newer Docker adds** | Goes through where the path is allowed | Refused until YorvoGate supports it |

Other tools read bodies and separate owners too. [How YorvoGate compares](docs/comparison.md) names them and says what's different.

## Quick start

Try it on any machine with Docker and Compose, a laptop included. Nothing is installed: you get the gate, and a client `jane` that has only its own socket.

```sh
mkdir yorvogate-try && cd yorvogate-try
curl -fsSLO https://raw.githubusercontent.com/yorvolabs/yorvogate/main/examples/try/compose.yaml
echo "DOCKER_GID=$(docker run --rm -v /var/run/docker.sock:/s docker:29-cli stat -c %g /s)" > .env
docker compose up -d
```

Now be `jane`:

```console
$ docker compose exec jane sh
/ # docker run --rm --name jane-hello --network none \
      --label com.docker.compose.project=jane hello-world
Hello from Docker!

/ # docker ps
CONTAINER ID   IMAGE     COMMAND   CREATED   STATUS    PORTS     NAMES

/ # docker stop yorvogate-try-gate-1
Error response from daemon: yorvogate: No such container: yorvogate-try-gate-1
```

The gate's container is running, but for `jane` it doesn't exist. Try `--privileged`, `--pid host` or `--volume /:/host` too.

To remove it, leave `jane` with `exit`, then run `docker compose down -v`.

**To run it for real,** follow the [install guide](docs/installation.md): it checks the release's signature, sets up the image (`ghcr.io/yorvolabs/yorvogate:1.0.0`) or the binary on Linux, and ends with a client that works.

## How it works

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/how-it-works-dark.png">
    <img src="docs/images/how-it-works-light.png" width="1280" alt="A scoped client sends a request. YorvoGate asks who is asking, reads the request the way Docker does, checks it against the policy, and forwards the checked values to Docker. A refused request stops at the gate, and the client gets the reason.">
  </picture>
</p>

For a client you don't trust:

1. **Who is asking?** Each client is a *scope*, known by its own socket, a token or a client certificate.
2. **Read the request.** Its body is decoded with Docker's own types, so YorvoGate and Docker can't understand it differently.
3. **Check it against the policy.** What isn't allowed is refused, and so is any field, parameter or endpoint YorvoGate doesn't know.
4. **Forward what was checked.** Docker gets a JSON body rebuilt from the checked values, not the client's own. An image archive is checked whole before Docker gets any of it. Only an archive copied into one of the client's own containers is passed on unread.

Decisions are logged as JSON, one line each, and counted in metrics. A refusal also tells programs [what would be accepted](docs/configuration.md#what-a-refusal-says), so an agent can correct its request.

## Who it's for

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/one-docker-dark.png">
    <img src="docs/images/one-docker-light.png" width="1280" alt="Three clients share one Docker through YorvoGate. The orchestrator, on a trusted listener, reaches what its allowlist names. The tenant jane, with a token, and the AI agent ana, on a socket of its own, each reach only what belongs to them.">
  </picture>
</p>

| You run | Each one gets | Start with |
|---|---|---|
| **AI agents** | A socket of its own, with no token to leak. A person can approve single requests | [An AI agent's Docker socket](docs/agents.md) |
| **Tenants or sites** | Its own Compose project. YorvoGate bounds its requests and connections, and can require memory and process limits | [Scope files](docs/configuration.md#scope-files-scoped-listeners) |
| **CI jobs** | A scope that ends by itself. Its containers, networks and volumes can be removed with it | [Expiring a scope](docs/configuration.md#expiring-a-scope) |
| **An orchestrator** | The endpoints you list, on a trusted listener | [Endpoint groups](docs/configuration.md#endpoint-groups-trusted-listeners) |

**A trusted listener is different.** YorvoGate checks which endpoints its client calls, not what's in the requests. A client that may create containers there, or run commands in them, is as good as root, so give one only to a program you'd trust with the machine.

## A policy in two files

The gate's configuration says who may connect, and where:

```yaml
version: 1
upstream: unix:///var/run/docker.sock
state_file: /var/lib/yorvogate/state.json

listeners:
  - name: clients
    mode: scoped
    # One socket per scope file: jane.json gets jane.sock
    scope_sockets: /run/yorvogate
    # The group that may open the sockets
    socket_group: "2001"
    scopes: /etc/yorvogate/scopes
```

A scope file says what one client owns. This is `/etc/yorvogate/scopes/jane.json`:

```json
{
  "version": 1,
  "owner": {"label": "com.docker.compose.project", "value": "jane"},
  "prefixes": ["jane-", "jane_"]
}
```

Add a file and its client can connect within 2 seconds, without a restart. Remove it and the client is out. `yorvogate check` reads both files and says what's wrong before you start.

## What it costs

| Request | Added by YorvoGate (median) |
|---|---|
| Inspect a container | Under 1 ms |
| Start a container | 1.5 to 2 ms, on Docker's 118 ms |
| Create a container | About 29 ms, on Docker's 37 ms. More where Docker inspects images slowly |
| Load a 1 GiB image | About 2.3 s, on Docker's 9.8 s |

Measured for 1.0.0 on Docker Engine 29.10.0. [Performance](docs/performance.md) has every figure, and how to repeat them.

## What it doesn't do

- **Fix Docker, runc or the kernel.** A flaw there isn't YorvoGate's layer. Keep them updated.
- **Watch inside a container.** It decides what may be created, not what runs in it.
- **Guard another way in.** A client that can open Docker's own socket goes around it.
- **Limit the network by default.** A scope's containers reach what their networks reach, unless you turn [egress](docs/configuration.md#egress) off.

The [threat model](docs/threat-model.md) lists every limit.

## Documentation

| Page | What's in it |
|---|---|
| [Installation](docs/installation.md) | From the signature to a client that works, with the image or the binary |
| [An AI agent's Docker socket](docs/agents.md) | Docker for an agent, without the host |
| [Configuration](docs/configuration.md) | Every setting, scope files, limits, monitoring, logs and reason codes |
| [Troubleshooting](docs/troubleshooting.md) | The message you got, and what to change |
| [Upgrading](docs/upgrading.md) | What to do before you update, from each version |
| [Threat model](docs/threat-model.md) | What YorvoGate holds, and what it doesn't |
| [Comparison](docs/comparison.md) | Other proxies and plugins, and what's different |
| [Performance](docs/performance.md) | What it costs, measured |
| [Compatibility](docs/compatibility.md) | What every 1.x release keeps |

New to the words? The [documentation's front page](docs/README.md) explains them.

## Security

Please report a vulnerability privately, as [SECURITY.md](SECURITY.md) says, never in a public issue. Releases are signed, carry an SBOM and build provenance, and their binaries are reproducible: [check what you install](docs/installation.md#1-check-the-signature).

## Help and contributing

- **Questions and bugs:** [SUPPORT.md](SUPPORT.md), or [contact@yorvolabs.com](mailto:contact@yorvolabs.com).
- **Working on YorvoGate:** [CONTRIBUTING.md](CONTRIBUTING.md). Everything runs in Docker.
- **What changed:** the [changelog](CHANGELOG.md).

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
