# Installing YorvoGate

This page takes one Linux machine from nothing to a YorvoGate that works: one client, `jane`, with a Docker socket of its own that reaches only its own containers, networks and volumes. Follow it from top to bottom. To look at YorvoGate first, without changing your machine, use the [quick start](../README.md#quick-start). The commands with `sudo` need root; that's right for a program in front of Docker's socket.

**The steps:** [check the signature](#1-check-the-signature) · [make the sockets' folder](#2-make-the-folder-for-the-sockets) · [write the configuration](#3-write-the-configuration-and-a-scope) · [start it](#4-start-it) · [check that it works](#5-check-that-it-works)

## What you need

- **Linux with systemd**, x86_64 or arm64, with AppArmor or SELinux enabled. Ubuntu has AppArmor. A Docker with neither is refused until you [accept it](configuration.md#dockers-defaults); Docker Desktop is one.
- **Docker Engine 29**, the version YorvoGate is [certified for](../SUPPORT.md#docker-engine), with its Compose plugin.
- **[cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 3**, to check the signature, and `jq`.

YorvoGate runs as a user without privileges and reaches Docker through the group of Docker's socket. This shows the group's number:

```bash
stat -c %g /var/run/docker.sock
```

## 1. Check the signature

Each release is signed by this repository's release workflow, for its own tag (Sigstore, keyless). Check it before you run anything: YorvoGate gets Docker's socket, which is root on the machine.

This checks the image's signature and keeps the digest it was checked for, so what you run later is what you checked. Work in a folder of its own, which will hold the Compose file:

```bash
mkdir -p ~/yorvogate && cd ~/yorvogate
version=1.0.0
digest=$(cosign verify "ghcr.io/yorvolabs/yorvogate:$version" \
  --certificate-identity "https://github.com/yorvolabs/yorvogate/.github/workflows/release.yaml@refs/tags/v$version" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  | jq -r '.[0].critical.image."docker-manifest-digest"')
echo "$digest"
```

It prints the digest, `sha256:` and 64 characters. Compare it with the one in the [release's notes](https://github.com/yorvolabs/yorvogate/releases). If it prints an error or nothing, stop here. A signature of another release (an older one, with its known flaws) doesn't pass: the version is part of what's checked.

To run the binary instead of the image, see [the binary](#the-binary-instead-of-the-image). To check what the image was built from, see [provenance](#what-the-image-was-built-from).

## 2. Make the folder for the sockets

YorvoGate makes its clients' sockets in `/run/yorvogate`, a folder its user (65532 in the image) can write. `/run` is emptied at every boot, so let systemd make the folder, now and at each boot:

```bash
echo 'd /run/yorvogate 0755 65532 65532 -' | sudo tee /etc/tmpfiles.d/yorvogate.conf
sudo systemd-tmpfiles --create /etc/tmpfiles.d/yorvogate.conf
```

Without it, Docker makes the missing folder as root's after a reboot, and YorvoGate can't make its sockets there.

The clients get a group of their own, which may open the sockets:

```bash
sudo groupadd --gid 2001 yorvogate-clients
```

If 2001 is taken, use another number, here and below.

## 3. Write the configuration and a scope

```bash
sudo mkdir -p /etc/yorvogate/scopes
```

`/etc/yorvogate/yorvogate.yaml`:

```yaml
version: 1
upstream: unix:///var/run/docker.sock
state_file: /var/lib/yorvogate/state.json

listeners:
  - name: clients
    scope_sockets: /run/yorvogate   # jane.sock: one socket per scope file
    socket_group: "2001"            # who may open them
    mode: scoped
    scopes: /etc/yorvogate/scopes
```

A scope is what one client may reach. `/etc/yorvogate/scopes/jane.json`:

```json
{
  "version": 1,
  "owner": {"label": "com.docker.compose.project", "value": "jane"},
  "prefixes": ["jane-", "jane_"]
}
```

What `jane` creates must carry that label and have a name that starts with one of those prefixes. Compose does both by itself for a project named `jane`. Start its projects with `docker compose up -d`, and follow them with `docker compose logs -f`. Without `-d`, Compose also reads Docker's events, which [a scope doesn't get](configuration.md#what-a-scope-may-do), so it ends with an error (`yorvogate: the header Accept is given more than once`).

Both files must be readable by YorvoGate's user, and writable only by root:

```bash
sudo chown -R root:root /etc/yorvogate
sudo chmod -R u=rwX,go=rX /etc/yorvogate
```

## 4. Start it

`compose.yaml`, in the folder from step 1:

```yaml
services:
  yorvogate:
    image: ghcr.io/yorvolabs/yorvogate@${YORVOGATE_DIGEST:?see step 4}
    restart: unless-stopped
    group_add: ["${DOCKER_GID:?see step 4}", "2001"]   # Docker's socket's group, and the clients'
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - /etc/yorvogate:/etc/yorvogate:ro
      - /run/yorvogate:/run/yorvogate
      - yorvogate-state:/var/lib/yorvogate

volumes:
  yorvogate-state:
```

Give it the digest you checked and the group of Docker's socket, in the same shell as step 1:

```bash
printf 'YORVOGATE_DIGEST=%s\nDOCKER_GID=%s\n' "$digest" "$(stat -c %g /var/run/docker.sock)" > .env
```

Check the configuration, the scope and Docker's own defaults, then start:

```bash
sudo docker compose run --rm yorvogate check --docker --config /etc/yorvogate/yorvogate.yaml
sudo docker compose up -d
```

## 5. Check that it works

Let a user of the machine be `jane`'s client: put it in the clients' group, then log in as it again (a group counts from the next login). It must not be in the `docker` group, which reaches Docker around YorvoGate.

```bash
sudo usermod -aG yorvogate-clients <user>
```

As that user, point Docker's client at `jane`'s socket:

```bash
export DOCKER_HOST=unix:///run/yorvogate/jane.sock
```

**Allowed:** a container of `jane`'s own, with its label, its name and no network:

```bash
docker run --rm --name jane-hello --label com.docker.compose.project=jane --network none hello-world
```

Docker pulls the image and the container says:

```
Hello from Docker!
This message shows that your installation appears to be working correctly.
```

**Refused:** the same command, with the machine's `/` mounted in the container:

```bash
docker run --rm --name jane-hello --label com.docker.compose.project=jane --network none --volume /:/host hello-world
```

```
docker: Error response from daemon: yorvogate: container.create jane-hello: Binds "/:/host": only named volumes of its own, never a host path
```

Both answers as shown mean you're done: `jane` has a Docker that works, and through this socket it can't reach the machine. If the second command says hello too, the client talks to Docker itself: check `DOCKER_HOST`.

| Instead, you see | Because |
|---|---|
| `permission denied while trying to connect` | The user isn't in the clients' group, or hasn't logged in again since. |
| `the name … isn't one of scope jane's` | The name must start with `jane-` or `jane_`. |
| No `jane.sock` in `/run/yorvogate` | The scope file or the folder was refused: `sudo docker compose logs` says why. |

[Troubleshooting](troubleshooting.md) has more messages, and what to change.

Everyone in the group can open every socket of this listener, and whoever opens a scope's socket is that scope. Before you add a second client, read how to keep them apart: [in containers](agents.md#an-agent-in-a-container) or [as users of the machine](agents.md#an-agent-on-the-host), where each needs a folder that's there after a reboot too.

A new scope file gets its socket within 2 seconds, without a restart.

## The binary instead of the image

Each release has static binaries for Linux, x86_64 (`amd64`) and arm64, with `SHA256SUMS` and its signature. Follow the same steps, with these differences.

**Step 1:** download the archive, check the signature of `SHA256SUMS`, then the archive against it:

```bash
version=1.0.0
archive=yorvogate-$version-linux-amd64.tar.gz   # or -arm64
base=https://github.com/yorvolabs/yorvogate/releases/download/v$version
curl -fsSL --remote-name-all "$base/$archive" "$base/SHA256SUMS" "$base/SHA256SUMS.sigstore.json"
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/yorvolabs/yorvogate/.github/workflows/release.yaml@refs/tags/v$version" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  && sha256sum --check --ignore-missing SHA256SUMS \
  && tar -xzf "$archive" yorvogate \
  && sudo install -m 0755 yorvogate /usr/local/bin/yorvogate
```

It installs only if it prints `Verified OK` and the archive's name with `OK`.

**Step 2:** make the clients' group, but not the folder: systemd makes it with the service. YorvoGate gets a user of its own:

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin yorvogate
```

**Step 4:** a systemd service instead of the Compose file, `/etc/systemd/system/yorvogate.service`:

```ini
[Unit]
Description=YorvoGate, a policy gate for the Docker API
After=docker.service
Wants=docker.service

[Service]
User=yorvogate
SupplementaryGroups=docker yorvogate-clients
RuntimeDirectory=yorvogate
StateDirectory=yorvogate
StateDirectoryMode=0700
ExecStart=/usr/local/bin/yorvogate serve --config /etc/yorvogate/yorvogate.yaml
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
CapabilityBoundingSet=
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true

[Install]
WantedBy=multi-user.target
```

`docker` is the group of Docker's socket. `Wants=`, not `Requires=`: with that one, stopping Docker would stop YorvoGate, and starting Docker wouldn't start it again. Check, then start:

```bash
sudo yorvogate check --docker --config /etc/yorvogate/yorvogate.yaml
sudo systemctl daemon-reload
sudo systemctl enable --now yorvogate
```

Its log is `journalctl -u yorvogate`. [Step 5](#5-check-that-it-works) is the same.

The binaries are reproducible: built from the tag (`make dist VERSION=$version` in the [development container](../CONTRIBUTING.md)), they have the same checksums.

## What the image was built from

The image carries its SBOM and build provenance. The signed index lists them by their digests, so the signature covers them. Read them by the digest you checked in [step 1](#1-check-the-signature):

```bash
docker buildx imagetools inspect "ghcr.io/yorvolabs/yorvogate@$digest" --format '{{json .Provenance}}' | jq 'map_values(.SLSA | {
  builder: .runDetails.builder.id,
  source: .buildDefinition.externalParameters.request.root.request.args."vcs:source",
  revision: .buildDefinition.externalParameters.request.root.request.args."vcs:revision",
  version: .buildDefinition.externalParameters.request.args."build-arg:VERSION"})'
docker buildx imagetools inspect "ghcr.io/yorvolabs/yorvogate@$digest" --format '{{json .SBOM}}'
```

For each platform, `source` is `https://github.com/yorvolabs/yorvogate`, `revision` is the commit the tag names (`git rev-parse "v$version^{commit}"`), `version` is the version, and `builder` is a run of this repository's Actions. These are claims the release workflow signed: they're worth what the signature's identity check is worth (this workflow, at this tag), and they don't check the build independently. The reproducible binaries do that.

## Where to go next

- **[Upgrading](upgrading.md):** how to move to the next version.
- **[Configuration](configuration.md):** every setting, scopes by token or client certificate, limits, and [monitoring](configuration.md#monitoring).
- **[Threat model](threat-model.md):** what YorvoGate holds, and what it doesn't.
- **[An AI agent's Docker socket](agents.md):** give an agent Docker without giving it the machine.
