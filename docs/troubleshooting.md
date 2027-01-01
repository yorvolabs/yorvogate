# Troubleshooting

Find the message you got, and what to change. In the examples the scope is `jane`, with the owner label `com.docker.compose.project=jane` and the prefixes `jane-` and `jane_`.

- [Read a refusal](#read-a-refusal)
- [The client can't connect](#the-client-cant-connect)
- [Creating a container](#creating-a-container)
- [Compose](#compose)
- [Networks, volumes and images](#networks-volumes-and-images)
- [Building images](#building-images)
- [Every request is refused](#every-request-is-refused)
- [YorvoGate doesn't start](#yorvogate-doesnt-start)
- [Still stuck](#still-stuck)

## Read a refusal

A message that starts with `yorvogate:` comes from YorvoGate. Any other error is Docker's, or the client's own.

```
yorvogate: container.create jane-tools: adding the capability CAP_NET_ADMIN isn't allowed (allowed: none)
           │                └ the object   └ what's wrong                                 └ what would be accepted
           └ the Docker request
```

Docker's clients show the message. The log has it too, with its [reason code](configuration.md#reason-codes) and a `request_id`. To see only the refusals:

```bash
sudo docker compose logs --no-log-prefix yorvogate | jq -c 'select(.msg == "refused" or .msg == "auth failed")'
```

With the binary, read `journalctl -u yorvogate -o cat` instead.

## The client can't connect

| You see | Why | Do this |
|---|---|---|
| `permission denied while trying to connect` | The user isn't in the socket's group, or hasn't logged in again since it joined | Add it to the group, then log in again |
| `connect: no such file or directory` | There's no socket for this scope: its file is missing or was refused, the scope has expired, or `DOCKER_HOST` names another path | [Run the check](#yorvogate-doesnt-start), which names every scope file it refuses, and why. Look for `scope expired` in the log |
| `Cannot connect to the Docker daemon`, in a container that worked before | YorvoGate restarted and made its sockets anew. The container still has the old one | Restart the client's container |
| `no such scope, or not its token` (or `its certificate`) | The scope, its token or its certificate is wrong. The client isn't told which | Look for `auth failed` in the log: `auth_failure` names the cause |
| `scope jane expired at …` | The scope's `expires` has passed | Write a later time in its file. To end the scope for good, remove the file |

## Creating a container

**`the name "" isn't one of scope jane's (jane-, jane_)`**

The container has no name, or one that isn't the scope's. Name it: `--name jane-tools`.

**`it must carry the label com.docker.compose.project=jane`**

Add the owner label: `--label com.docker.compose.project=jane`. Networks and volumes need it too.

**`NetworkMode "default" isn't allowed: a container joins its scope's networks`**

Every container on Docker's default network can reach every other one there, so a scope can't use it. Make a network of its own, or use `--network none`:

```bash
docker network create --label com.docker.compose.project=jane jane-net
docker run -d --name jane-web --label com.docker.compose.project=jane --network jane-net nginx
```

**`Binds "/:/host": only named volumes of its own, never a host path`**

A scope can't mount a path of the machine, its own project folder included (`-v .:/app`). Use a named volume, and copy the files in with `docker cp`, or build them into the image:

```bash
docker run -d --name jane-db --label com.docker.compose.project=jane --network jane-net \
  -e POSTGRES_PASSWORD=change-me -v jane-data:/var/lib/postgresql postgres:18
```

**`PortBindings: privileged containers, published ports and devices aren't allowed`**

A scope can't publish a port on the machine. Put a reverse proxy in front, on a [shared network](configuration.md#scope-files-scoped-listeners) that the scope's file names.

**`adding the capability CAP_NET_ADMIN isn't allowed (allowed: none)`**

Remove it from the request. If every scope on the listener should have it, the operator adds it to the listener's [`capabilities`](configuration.md#containers-scoped-listeners). If only a few requests need it, [a person can approve them](configuration.md#asking-a-person) one at a time.

## Compose

**`the name "other_default" isn't one of scope jane's (jane-, jane_)`**

Compose names and labels everything after the project. Name the project as the scope's label does: `docker compose -p jane up -d`.

**`the header Accept is given more than once`**

Docker's client sends this when it reads Docker's events, which a scope doesn't get. Two commands do:

| Instead of | Use |
|---|---|
| `docker compose up` | `docker compose up -d`, then `docker compose logs -f` |
| `docker events` | `docker ps`, `docker inspect`, `docker logs -f` |

The containers of a `docker compose up` that ended this way may be running already: look with `docker compose ps`.

## Networks, volumes and images

| You see | Why | Do this |
|---|---|---|
| `No such container`, and you know it exists | It isn't this scope's, or the ID has fewer than 12 digits | Use its name, or 12 digits of its ID, as `docker ps` prints them |
| `plugin.inspect isn't allowed for scope jane` | `docker inspect` found no object of that name that's the scope's, and tried plugins last | Check the name, or ask for one kind: `docker container inspect` |
| `the volume "data" isn't one of its own names` | A volume's name needs the scope's prefix | `jane-data` |
| `Subnet isn't allowed: scope jane has no subnets of its own` | The network names its addresses, and the scope's file gives it none | Leave `--subnet` out, or have the operator add the range to the file's [`subnets`](configuration.md#scope-files-scoped-listeners) |
| `the registry ghcr.io isn't one this listener's scopes may pull from (docker.io)` | Only Docker Hub is allowed unless the listener says otherwise | The operator adds it to [`pulls.registries`](configuration.md#pulls-scoped-listeners) |
| `docker.io/my/app:1 isn't in one of scope jane's image namespaces (none)` | A scope tags, loads and deletes images only under its own names | The operator gives the file an [`images`](configuration.md#scope-files-scoped-listeners) namespace |
| `… has what scope jane may not have now` when a container starts | The scope may no longer have something the container has on its networks | Recreate it: `docker compose up -d --force-recreate` |

## Building images

**`failed to build: … the name "buildx_buildkit_default" isn't one of scope jane's`**

Docker's own builder can reach too much, so a scope doesn't get it. An image is built by a rootless [builder](configuration.md#builders) that the operator runs for the scope. Or build elsewhere, and pull the image.

## Every request is refused

| You see | Why | Do this |
|---|---|---|
| `Docker's defaults would widen what scopes may do` | Docker's own settings would let containers do more than the policy allows | [Run the check](#yorvogate-doesnt-start): it names the setting. On Docker Desktop, which has neither AppArmor nor SELinux, see [Docker's defaults](configuration.md#dockers-defaults) |
| `Docker's defaults haven't been read yet` | Docker is starting, or doesn't answer | Wait for Docker. YorvoGate asks again by itself |
| `API version … isn't supported`, or `isn't served by Docker on this host` | The client asks for an API version that YorvoGate (the first) or Docker (the second) doesn't serve | Unset `DOCKER_API_VERSION` in the client |
| `this scope has 64 requests in flight` | The scope has as many requests open as the listener allows | Close streams such as `logs -f`, or raise [`limits.requests`](configuration.md#limits) |

## YorvoGate doesn't start

Run the check. It reads what the start reads, and says what's wrong:

```bash
sudo docker compose run --rm yorvogate check --docker --config /etc/yorvogate/yorvogate.yaml
sudo yorvogate check --docker --config /etc/yorvogate/yorvogate.yaml   # the binary
```

| The log says | Do this |
|---|---|
| `bind: permission denied` | YorvoGate's user can't write the sockets' folder. Make it as the [install guide](installation.md#2-make-the-folder-for-the-sockets) does |
| A key of the configuration that isn't known | It's misspelled, or from a later release than the one you run |

If it worked until a reboot, the sockets' folder is gone: `/run` is emptied at every boot, so [systemd must make it](installation.md#2-make-the-folder-for-the-sockets).

## Still stuck

[Open an issue](https://github.com/yorvolabs/yorvogate/issues/new/choose) with `yorvogate version`, Docker's version, the message, and the log line with its `request_id`. Remove names you don't want public. If a client got **more** than its policy allows, don't open an issue: [report it privately](../SECURITY.md).
