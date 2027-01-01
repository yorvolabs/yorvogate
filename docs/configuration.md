# Configuration

This is the reference for every setting, and for what YorvoGate answers and logs. To set it up for the first time, follow the [install guide](installation.md). New words such as *scope* and *listener* are explained on the [front page](README.md#the-words-used-here).

**YorvoGate reads two kinds of files:**

| File | Says | Changes take effect |
|---|---|---|
| The configuration, one YAML file (`--config`, by default `/etc/yorvogate/yorvogate.yaml`) | Who may connect, where, and under which rules | On [`SIGHUP`](#reloading-the-configuration). Some settings need a restart |
| A scope file, one JSON file per client (`<scopes>/<name>.json`) | What one client owns | Within 2 seconds, or at once on `SIGHUP` |

Both are read strictly. An unknown key, an invalid value or a second YAML document is refused with the reason, never replaced by a default. Check them before you start:

```bash
yorvogate check --config /etc/yorvogate/yorvogate.yaml            # the configuration and every scope file
yorvogate check --docker --config /etc/yorvogate/yorvogate.yaml   # and Docker's own defaults
```

## Contents

**Listeners and policy**
- [The configuration file](#the-configuration-file)
- [Scope sockets](#scope-sockets)
- [TLS and client certificates](#tls-and-client-certificates)
- [Containers](#containers-scoped-listeners)
- [Pulls](#pulls-scoped-listeners)
- [What a scope may do](#what-a-scope-may-do)
- [Endpoint groups of trusted listeners](#endpoint-groups-trusted-listeners)

**Scopes**
- [Scope files](#scope-files-scoped-listeners)
- [Log options](#log-options) and [egress](#egress)
- [How a client names its scope](#how-a-client-names-its-scope)
- [Rotating a token](#rotating-a-token), [expiring a scope](#expiring-a-scope), [removal at expiry](#removal-at-expiry) and [peer users](#peer-users)
- [Scope status](#scope-status)
- [Builders](#builders)

**Running it**
- [The state file](#the-state-file)
- [The image spool](#the-image-spool)
- [Limits](#limits)
- [Asking a person](#asking-a-person)
- [Docker's defaults](#dockers-defaults)
- [Reloading the configuration](#reloading-the-configuration) and [stopping](#stopping)

**What it answers and logs**
- [Reason codes](#reason-codes) and [what a refusal says](#what-a-refusal-says)
- [Monitoring](#monitoring)
- [Logs](#logs)
- [Formats and versions](#formats-and-versions)
- [Migrating from 0.1.0](#migrating-from-010)

## The configuration file

This example has the top-level settings and one listener of each kind. Each optional block has its own section below. Most setups need far less: the [install guide](installation.md#3-write-the-configuration-and-a-scope)'s is 10 lines.

```yaml
version: 1                              # the format (required)
upstream: unix:///var/run/docker.sock   # Docker's socket (required)

api:                                    # Docker API versions accepted (optional)
  min: "1.44"                           # the oldest; 1.44 is the lowest allowed
  max: "1.57"                           # the newest; at most what this build knows

body_limit: 1048576                     # the largest body read whole, in bytes (4096 to 64 MiB; a create's, at most 4 MiB)
load_limit: 8589934592                  # the largest image archive a scope loads (1 MiB to 256 GiB)
state_file: /var/lib/yorvogate/state.json  # scopes' last valid claims, kept across restarts (optional; see below)
# admin:                                # metrics, health and readiness (optional; see Monitoring)
#   address: unix:///run/yorvogate/admin.sock  # or tcp://127.0.0.1:9100: loopback only
#   socket_group: "2002"                # for a unix socket
#   scope_labels: false                 # true: refusals counted per scope too
# spool:                                # image loads in flight, every scope's together (optional; see The image spool)
#   dir: /var/lib/yorvogate/spool       # on disk; by default spool/ beside state_file
#   limit: 8589934592                   # the bytes they keep there together (by default load_limit)
#   loads: 2                            # how many run at once (by default half the CPUs, at least 1)
#   ratio: 16                           # what an archive may decompress to: at most 16 times its size (0: off)
#   unpacked: 34359738368               # ...and at most this, whatever its size (by default 4 × load_limit)
# daemon: {without_lsm: true}           # accept a Docker with neither AppArmor nor SELinux (see Docker's defaults)
# limits: {connections: 4096}           # every scoped listener's connections together (see Limits)
# shutdown_grace: 8s                    # how long a stop waits for requests and streams (0s to 10m; see Stopping)

listeners:                              # at least one
  - name: orchestrator                  # lowercase letters, digits and dashes; in logs
    address: unix:///run/yorvogate/orchestrator.sock  # unix:///absolute/path (made 0660), or tcp://host:port
    socket_group: orchestrator          # a unix socket's group, a name or a number (optional)
    mode: trusted
    allow:                              # endpoint group => read or write
      system: read
      containers: write

  - name: tenants
    address: unix:///run/yorvogate/tenants.sock
    socket_group: tenants
    mode: scoped
    scopes: /etc/yorvogate/scopes       # the folder of scope files
    containers:                         # what scopes' containers may ask of the host (below)
      capabilities: [NET_BIND_SERVICE]
      drop_all_capabilities: true
      no_new_privileges: true
      max_memory: 1073741824
      max_pids: 512
      protected_images: [registry.example.com/tenants/]
    pulls:                              # the registries and platforms scopes' pulls may reach (below)
      registries: [docker.io, registry.example.com]
    # approvable:                       # what a person may approve beyond the above (see Asking a person)
    #   capabilities: [NET_ADMIN]
    #   max_memory: 4294967296
    # approvals: {hold: 30s, lifetime: 10m, pending: 4}

  - name: sites                         # each scope on a socket of its own, instead of an address
    scope_sockets: /run/yorvogate/sites # <scope>.sock for each valid scope file
    socket_group: quire                 # who may connect (optional; YorvoGate's own group if left out)
    mode: scoped
    scopes: /etc/yorvogate/sites
    builder_apparmor_profiles: [yorvogate-buildkit-rootless]  # profiles a builder may run under
    # allow_privileged_builders: true   # any builder, privileged included: the scope is root on the host
    # expiry_removal: true              # scopes may ask for their objects removed at expiry (needs state_file)

  - name: remote                        # scopes on another host: each client's certificate is its scope
    address: tcp://0.0.0.0:2376         # off loopback: mTLS required (below)
    mode: scoped
    scopes: /etc/yorvogate/remote
    tls:
      certificate: /etc/yorvogate/tls/server.pem
      key: /etc/yorvogate/tls/server.key
      client_ca: /etc/yorvogate/tls/scopes-ca.pem   # only this file's CAs, never the system's
    # plaintext: i-understand           # off loopback without mTLS: cleartext, readable and replayable
```

**API versions.** A client that negotiates its version, as the Docker CLI, Compose and buildx do, asks for one that YorvoGate and Docker both serve. So you can upgrade Docker before YorvoGate without locking clients out.

- Every answer gives the newest version both serve, in the `Api-Version` header and in `/version`. A newer Docker's own is given as `max`, and its minimum as `min` when that's older.
- A Docker older than `min` keeps its own version. Then no version is served by both, and YorvoGate refuses its clients' requests, saying so.
- A scope's request for a version YorvoGate serves but Docker doesn't is refused with `daemon.version-not-served` before anything is checked, naming the versions both serve. A client that pins its version may send one.
- Until Docker's versions have been read, Docker answers instead. When Docker doesn't give its oldest version, it answers any version up to its newest.
- A trusted listener leaves the version to Docker.

## Scope sockets

A scoped listener can give each scope a unix socket of its own, instead of one address for all. Write `scope_sockets: <folder>` in place of `address`. For each valid scope file, YorvoGate makes `<folder>/<scope>.sock`, and a request on it is that scope's, with no header and no token.

This is also how builds are scoped. buildx doesn't send `config.json`'s `HttpHeaders` on its own connections, but it connects to whatever socket its Docker context names.

**Whoever can open a scope's socket is that scope.** Keep the folder where only the orchestrator can reach it, and give each client its own socket alone. Never give a client the folder.

- **A socket comes and goes with its scope file.** The folders are read every 2 seconds, and at once on `SIGHUP`. When a scope is removed, expires or is no longer valid, its socket closes, with every connection on it, streams (attach, exec) included.
- **A request may not name another scope.** One on `jane`'s socket with `X-YorvoGate-Scope: bob` is refused, never acted on as `bob`.
- **`token_sha256` is optional** in these scope files. A file that has one may serve a token listener too.
- **Permissions.** YorvoGate makes the sockets, so its user needs write access to the folder. A socket is mode `0660`, owned by YorvoGate's user and `socket_group`. Nobody else can connect before the mode and group are set.
- **Without `socket_group`,** a socket gets the group of any new file in its folder: YorvoGate's own, or the folder's where the folder is set-group-ID. This holds for every unix socket, the admin listener's too.
- **No other socket may be in the folder,** or in a folder under it: a scope of its name would have its place. A listener's `address` or `admin.address` there is refused, symbolic links followed.
- **A file there that isn't a socket** is left alone. That scope's socket isn't made, which is logged and tried again at the next scan.

**When a socket's file already exists.** This holds for every unix socket YorvoGate opens:

| The file | What YorvoGate does |
|---|---|
| Was removed or replaced while YorvoGate runs | Makes it again at the next read. Open connections go on |
| Is served by another running process | Leaves it alone, and reports an error. Stop the old YorvoGate before you start the new one |
| Is served by nobody | Replaces it |
| Is another user's, so its state can't be told | Reports an error. If no YorvoGate is running, remove the file |

A YorvoGate that stops removes its own file only, never its successor's.

## TLS and client certificates

Use this for clients on another host. A TCP listener takes `tls`, with its `certificate` and `key` (PEM files). With `client_ca` too, clients must show a certificate from those CAs (mTLS). An empty `client_ca` is refused.

- YorvoGate speaks TLS 1.3 only.
- It reads the files again every 2 seconds and on `SIGHUP`, so a renewed certificate needs no restart.
- When files don't load, the last good ones stay in use, and the log has an error. A client CA that doesn't load never leaves a listener without client verification.
- `yorvogate check` warns when a certificate expires within 14 days.

**Off loopback, a TCP listener needs mTLS,** whatever its mode. Otherwise the configuration is refused, unless the listener says `plaintext: i-understand`. A trusted listener has no other authentication, and a token sent in cleartext can be read and replayed. Loopback addresses (`127.0.0.1`, `[::1]`) need neither. A host name never counts as loopback, `localhost` included, because names aren't resolved.

### On a scoped listener, the certificate is the scope

This holds with `client_ca`. Without it, clients still send a token.

- **Its name.** The subject has exactly one common name, and it's exactly a scope file's name.
- **Its use.** The extended key usage includes client authentication (`clientAuth`). A server's certificate from the same CA is refused.
- **Any certificate the CA issues with the name `jane` is `jane`.** Keep a CA for each listener's clients, and pin each scope's keys in its file (`certificates`), so you can revoke one without changing the CA. `yorvogate check` warns about scopes that pin none.
- **It's the only credential.** No token is needed, and a request that sends `X-YorvoGate-Token` is refused. A request may name its scope (`X-YorvoGate-Scope`), but only its own.
- **It's checked on every request,** on a connection kept alive too. It's refused once it has expired, its CA was removed from `client_ca`, or its scope no longer pins it. Requests being answered, streams included, then end at the next scan. So they do when the scope is removed or no longer valid.
- **buildx sends it too,** unlike a token. With a Docker context that has the scope's certificate, its `remote` driver reaches the scope's builder. Make that context the current one as well, since `--load` sends the result to the current endpoint.

### On a trusted listener

With `client_ca`:

- A certificate that a CA in the file issued directly may connect. One under an intermediate may not, whichever intermediates the client sends. If your orchestrator's certificate comes from an intermediate, list that intermediate in `client_ca`.
- `clients: [{sha256: …}]` limits it to those public keys. An empty list is refused.
- It's checked on every request. Its requests and streams end when it expires or its CA is removed.
- Removing a pin takes effect at the next [reload](#reloading-the-configuration), which ends that certificate's requests and streams and no others. A reload whose `clients` is empty is refused, so the earlier pins stay. To let no one in, remove the listener.

### Give each trust level its own root

A trusted listener and a scoped listener can't share a CA (by public key), nor can one's CA chain up to the other's. Clients send their own intermediates, so under a shared root a scope's certificate would open the trusted listener. YorvoGate refuses such files at the start. At a later read it does too, and the last good ones stay in use.

Two CAs that are related only through an intermediate in neither file can't be seen. The trusted listener's direct-issuance rule refuses those.

### Example: a CA, a scope's certificate and its pin

```sh
openssl req -x509 -new -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 -days 3650 \
  -subj "/CN=YorvoGate scopes CA" -keyout scopes-ca.key -out scopes-ca.pem

mkdir -p jane
printf 'extendedKeyUsage=clientAuth\n' > client.ext
openssl req -new -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 -subj "/CN=jane" \
  -keyout jane/key.pem -out jane.csr
openssl x509 -req -in jane.csr -CA scopes-ca.pem -CAkey scopes-ca.key -days 90 \
  -extfile client.ext -out jane/cert.pem

openssl x509 -in jane/cert.pem -pubkey -noout | openssl pkey -pubin -outform der | sha256sum
```

The last line is the pin: `"certificates": [{"sha256": "<it>"}]` in `jane.json`. The client uses a Docker context with its certificate, its key, and the CA of YorvoGate's own certificate:

```sh
docker context create gate --docker "host=tcp://gate.example:2376,ca=/path/to/gate-ca.pem,cert=jane/cert.pem,key=jane/key.pem"
```

Or set `DOCKER_HOST=tcp://gate.example:2376 DOCKER_TLS_VERIFY=1 DOCKER_CERT_PATH=<a folder with ca.pem, cert.pem and key.pem>`. Always verify (`--tlsverify`, `DOCKER_TLS_VERIFY=1`): a client that doesn't would talk to whoever answers.

**To rotate a certificate,** pin the new key beside the old one, give the client the new certificate, then remove the old pin.

## Containers (scoped listeners)

What a scope's containers may ask of the host. What isn't listed is refused.

**These are never allowed,** whatever the configuration says:

- privileged containers, devices and GPUs;
- host paths: bind mounts, and volumes bound to the host;
- the host's namespaces: PID, IPC, UTS, user, cgroup and network;
- published ports, legacy links, and Docker's default bridge;
- kernel parameters, real-time scheduling, and a disabled OOM killer;
- another cgroup parent, runtime annotations and storage options;
- unmasked or writable `/proc` paths.

**These are yours to set,** under a listener's `containers`:

| Key | Default | Meaning |
|---|---|---|
| `capabilities` | none | Capabilities that may be added, by name without `CAP_` (`ALL` never) |
| `drop_all_capabilities` | `false` | Every container must drop all capabilities first (`CapDrop: [ALL]`) |
| `no_new_privileges` | `false` | Every container must run with `no-new-privileges` |
| `security_options` | none | Other security options allowed, exactly as written. `no-new-privileges` always is. Listing `no-new-privileges=false` lets containers take back what a hardened daemon's default gives them |
| `runtimes` | none | Runtimes allowed besides Docker's default |
| `log_drivers` | none | Log drivers allowed besides `json-file`, `local` and `none` |
| `log_options` | none | Options of those drivers, each with the exact values allowed: `syslog-address: [udp://10.0.0.9:514]`. See [log options](#log-options) |
| `max_log_buffer` | 4 MiB | The largest `max-buffer-size` a container's log may ask, in bytes |
| `ulimits` | none | Ulimits that may be set, by name (`nofile`) |
| `max_memory` | — | When set (bytes, at least 6 MiB), every container must have a memory limit, up to this. See below for swap |
| `max_pids` | — | When set, every container must have a process limit, up to this |
| `protected_images` | none | Image name prefixes (ending with `/`) that a scope may use only within its own `images` |
| `egress` | — | `none`: every scope's containers and builders join only internal networks ([egress](#egress)). An empty one is refused |

**These are requirements, not defaults.** With `max_memory: 1073741824`, a container without a memory limit is refused, not given one. For example, with `drop_all_capabilities`, `no_new_privileges`, `max_memory` and `max_pids` all set, `jane` runs:

```sh
docker run -d --name jane-web --label com.docker.compose.project=jane --network jane-net \
  --cap-drop ALL --security-opt no-new-privileges --memory 512m --pids-limit 256 nginxinc/nginx-unprivileged
```

**Swap.** With `max_memory`, `MemorySwap` (memory and swap together) is left unset, as Docker bounds it by default, or is between the limit and twice it. It's never `-1` (unlimited). On `container.update`, a limit that's left out stays as the container has it, and one that's given is checked the same way.

**Every field is known.** YorvoGate reads a container's configuration with Docker's own types. Each field is free (it has no power over the host or other scopes: the command, environment, user, health check, restart policy, CPU shares), checked by a rule, or refused when set. A field a newer Docker adds is refused until YorvoGate supports it. An empty map or list asks for nothing, as Docker reads it, except in `MaskedPaths` and `ReadonlyPaths`, where an empty list unmasks `/proc`.

## Pulls (scoped listeners)

Which registries Docker may reach for a scope, and for which platforms. Without `pulls`, only Docker Hub is allowed.

```yaml
    pulls:
      registries: [docker.io, registry.example.com]
      platforms: [linux/arm64]
```

| Key | Default | Meaning |
|---|---|---|
| `registries` | `[docker.io]` | The registries a scope's pulls, distribution inspections and searches may reach. Each is a host, with a port if it has one (`registry.example.com`, `registry.local:5000`, `10.0.0.5:5000`, `[::1]:5000`), matched exactly, in any case. No wildcards, schemes or paths, and an empty list is refused. `docker.io` is also `index.docker.io` and `registry-1.docker.io` |
| `platforms` | none | Platforms a pull may name besides the host's own, as containerd writes them (`linux/arm64`, `linux/arm/v7`) |

**List only a registry you trust with every scope's images.** On Docker's containerd image store, a pulled image is made of the blobs its manifest names, and Docker doesn't fetch a blob it already has. A registry that serves manifests naming blobs the puller can't read could give a scope another scope's layers. Docker Hub and ghcr.io refuse such manifests. A registry also decides where Docker fetches blobs from, since it may redirect.

- **A registry is listed for the whole listener,** never for one scope. A scope's `images` namespace on an unlisted registry (`ghcr.io/jane/`) doesn't allow that registry, and `yorvogate check` gives a notice for each such scope.
- **Loopback, link-local and private addresses are refused unless listed,** as every registry is: `localhost`, `127.0.0.1`, `169.254.169.254`, `10.0.0.5:5000`. YorvoGate doesn't resolve names, so a listed host is trusted whatever it resolves to.
- **Only what Docker fetches is covered.** A scope's builder fetches a `FROM` image over its own container's network, and any container can reach what its network reaches. To restrict that, see [egress](#egress), and the host's firewall.

**Which registry a request reaches** is read as Docker reads it. For a pull (`fromImage`) and a distribution inspection, the first part of a name with a `/` is a registry when it's `localhost`, has a `.` or a `:`, or isn't all lowercase. Anything else is on Docker Hub. For a search (`term`), only `localhost`, a `.` or a `:` make one. A request for an unlisted registry is refused before Docker is asked.

**Which platform a pull may name.** The host's, which Docker's version gives (`Os`, `Arch`), or one listed. On the classic image store, pulling another platform changes what a shared name runs for every scope.

- A `platform` is read with containerd's table: `linux/x86_64` is `linux/amd64`, `linux/aarch64` and `linux/arm64/v8` are `linux/arm64`, and `linux/armhf` is `linux/arm/v7`. It's refused in uppercase, as an OS or architecture alone, or as anything else that isn't `os/arch` or `os/arch/variant`.
- Docker's version gives no variant, so a 32-bit `arm` host is taken as `linux/arm/v7`. On an ARMv6 host, list `linux/arm/v6` to pull the host's own, and know that `linux/arm/v7` is allowed though the host can't run it.
- If Docker's own platform can't be read, a pull that names a platform is refused, saying why. One that names none isn't.
- The `platform` of a save, load, inspection, history or container create isn't checked. It chooses among what Docker already has, under names the scope may use.

## What a scope may do

In short: run and manage containers, networks, volumes and images of its own, within the listener's rules. Another scope's objects are answered as if they didn't exist.

| On | A scope may | Only |
|---|---|---|
| **Docker itself** | `_ping`, `version`, `info` | A [part of the answer](#what-version-and-info-tell) |
| **Containers** | create | By [the rules above](#containers-scoped-listeners), with its label, and a name under its prefixes. From an image it may read, by name or ID, whose own labels don't mark it as another scope's (Docker merges them into the container) |
| | list, prune | Its own |
| | inspect, logs, stats, start, stop, kill, wait, attach, archive, delete, rename… | Its own. A rename keeps a name of its own. Some need a container [without host access](#a-container-made-elsewhere) |
| | update | New limits, checked as at create |
| **Exec** | create, start, resize, inspect | In its own containers, never privileged |
| **Networks** | create | A bridge with its label and a name under its prefixes, no driver options, and the default IPAM. With [`subnets`](#subnets) in the scope's file, it must name a subnet inside them. Without, it names no address (`Subnet`, `IPRange`, `Gateway`, `AuxiliaryAddresses`), and Docker picks |
| | list, prune, delete | Its own |
| | inspect, connect, disconnect | Its own, and the shared networks its file names, with only its aliases and addresses there. [What an inspection tells](#what-an-inspection-tells) |
| **Volumes** | create | A local volume with its label and a name under its prefixes, without driver options: with them, a local volume mounts any host path |
| | list, inspect, prune, delete | Its own |
| **Images** | pull | By name, from a [listed registry](#pulls-scoped-listeners), for the host's platform or a listed one, not into another scope's protected namespace. Never an import (`fromSrc`) |
| | list, inspect, history, save | Images with a name the scope may see, by name or [ID](#names-and-ids) |
| | distribution | A name that isn't in another scope's protected namespace, on a [listed registry](#pulls-scoped-listeners) |
| | search | On a listed registry |
| | tag, delete | Only names in its own image namespaces (`images`): any other name may be another's to run |
| | load | Only names in its own image namespaces. [How an archive is checked](#loading-an-image) |
| **Its builders** | inspect, and an exec of `buildctl dial-stdio` | [Builders](#builders). No resize, no inspect of the exec |

**Everything else is refused:** push, image prune, commit, import, build, events, auth, plugins, swarm and BuildKit sessions.

**A list or a prune of containers, networks or volumes finds only the scope's own,** because YorvoGate adds the scope's owner label to the request's filters. What another scope's owner label marks too is [left out](#an-object-two-scopes-labels-mark). It's left out after Docker applied a `limit`, so a list may have fewer entries. Every list and prune, the image list too, takes only [these filters](#filters).

### What version and info tell

- **`version`:** Docker's version, API versions and platform, and its Engine's. Not the kernel's, the build details, or the versions of containerd, runc and docker-init.
- **`info`** has:
  - Docker's version, OS type and architecture;
  - the image store (`Driver`, and `DriverStatus`'s `driver-type`, which buildx reads);
  - the cgroup and logging settings, the default runtime and the feature flags;
  - the security options' names, and a profile when it's `builtin`, `default` or `unconfined`, never a path;
  - swarm, as `inactive`;
  - the plugins and runtimes the scope may use;
  - the scope's own counts: its containers, and the images it may see.
- **`info` leaves out** the host's name, kernel, CPUs and memory, Docker's root, proxies, registry configuration, labels and warnings, other scopes' activity, and any field a newer Docker adds.

### What an inspection tells

**A network's** has only the scope's own containers, and only the fields that describe the network itself. It doesn't say how many addresses are in use (`Status`), nor the swarm's `Services` and `Peers`, nor any field a newer Docker adds.

**An image's,** and its entry in a list, have only the fields that describe the image:

- which containers run it, how many, and what it shares with other images are answered as Docker answers what it didn't calculate (`Containers` and `SharedSize` are `-1`);
- a name the scope may not see is left out wherever Docker gives one (`RepoTags`, `RepoDigests`, `Identity`, a descriptor's annotations);
- an inspection has no `Metadata`, whose `LastTagTime` is when anyone last tagged the image;
- a field a newer Docker adds is left out.

**An image list** leaves out other scopes' images (any name in a protected namespace that isn't the scope's), images without a name, and an image [too large to list](#an-image-too-large-to-list).

**An image with no name is no one's.** Docker doesn't record who built or loaded an image, and its labels are whatever its build or registry put there. So YorvoGate knows an image's owner only by its names. A rebuild moves the name to the new image, and the old one then has none: the scope doesn't see it by its ID either, though a trusted listener does. To keep one to roll back to, tag it before you rebuild:

```sh
docker image tag quire-sites/jane/web:1 quire-sites/jane/web:before-update
```

### Loading an image

YorvoGate keeps the archive in [the image spool](#the-image-spool), up to `load_limit`, until all of it is checked. Then Docker gets it.

- **Its names.** Every name it gives, whichever image store Docker has, must be in the scope's own namespaces. That's `manifest.json`'s tags and `repositories` (the classic store), and each image that `index.json` lists (the containerd store), by its `io.containerd.image.name` or else its `org.opencontainers.image.ref.name` as it is, a bare one too.
- **Its content.** It must hold every blob that `index.json` and `manifest.json` reach (nested indexes, manifests, configs, layers, attestations), each matching its digest and size. Otherwise it's refused, naming the first digest.
- **Its entries.** Each is a regular file or a directory. A link or a special entry is refused, since it could make Docker read a name or blob the check never saw.
- **Its format.** Plain, gzip or bzip2 (xz and zstd are refused), in a POSIX, PAX or GNU tar. Its first entry's name starts with printable characters, and only padding follows its end.

Two archives that are refused, and what to do:

| The archive | Do this |
|---|---|
| A pulled multi-platform image, saved without `--platform`: it names platforms it doesn't hold | `docker save --platform linux/amd64 …`, or pull every platform first |
| Saved by Docker 24 or earlier, which wrote a symlink for a layer shared between images | Save it again with Docker 25 or later |

### A container made elsewhere

A container's owner label says which scope it's for, not that YorvoGate made it. An orchestrator may make one for a scope on a trusted listener, or one may exist before its scope does. It may then have settings a scope may not ask for, and running code in it would give them to the scope.

So the scope may **inspect it, read its logs, stop it and remove it**. Whatever runs code in it, reads or writes its files or lists its processes is refused (`scope.container-host-access`), naming what it has: start, restart, unpause, attach, archive, export, top and exec. So is a new container that joins its namespaces or volumes. Recreate it through the scope's listener.

**What makes a container one of these:**

- the host's namespaces, devices or paths;
- more capabilities than the listener's `capabilities` and what it makes [approvable](#asking-a-person), which stay in the container's own namespaces;
- another runtime than Docker's default and the listener's `runtimes`;
- annotations, which a runtime may act on;
- another container's cgroup, or legacy links;
- unconfined security options, or `/proc` or `/sys` paths left open that every Docker masks;
- a volume that isn't the scope's own.

A container is read as Docker reports it, so one made with none of those settings has none.

**What isn't refused:**

- **Docker's default capabilities, and a missing `no-new-privileges`,** though a create on a listener with `drop_all_capabilities` or `no_new_privileges` must drop and set them. They stay in the container, but on a shared network `NET_RAW` lets it forge packets. An orchestrator that makes containers for a scope should drop them itself.
- **What gives the code in it nothing more:** published ports, kernel parameters, a cgroup parent, a log driver, limits.
- **A capability the listener makes approvable** counts as approved on a container the orchestrator gave it to. The scope may exec in it, and no person is asked.

A privileged exec that a trusted client created in a scope's container is refused the same way: the scope may inspect it, but not start or resize it.

**Its volumes** are the ones Docker says it mounts. Each must be a plain local volume that's the scope's by its label, whatever its name is now, or one with no owner's label that only the scope's own containers mount, stopped ones included. Those are an anonymous volume, or one that `docker run -v name:/path` made before YorvoGate labeled it.

### How another scope's objects are answered

As Docker answers objects that don't exist, and in about the same time. A refusal is held until it has taken as long as the slowest of the endpoint's last 256 decisions that found an object, at most 250 ms. So how long Docker takes to look up a name tells little of whether it's another's. The [threat model](threat-model.md#timing) says how little. A request that's allowed isn't held.

A request is forwarded with the full ID that YorvoGate checked, so what Docker acts on is what was checked.

### What a container has on its networks

A container's networks are checked when it's created or connected, and again **each time it starts** (start, restart, unpause). So are its aliases, addresses, hostname and name on a shared one. In between, they may stop being the scope's:

- its scope file loses a shared network, an alias or an address;
- another scope arrives whose prefix covers the name;
- a network the container has only by name is another's by then. Docker looks it up at the container's first start.

The start is then refused (`policy.network`), saying what the container has. Recreate it, as `docker compose up -d --force-recreate` does. A create that joins such a container's network is refused too.

**A running container keeps what it has.** YorvoGate doesn't stop or disconnect it. With a restart policy, Docker also starts it again itself, without asking YorvoGate: when its process ends, which the scope can bring about, or when Docker restarts. To end it, stop it (`docker stop`), remove or recreate it, or disconnect it from the network through a trusted listener. The scope's status lists it in [`withdrawn`](#scope-status), and `check --docker` warns of it, so an orchestrator that takes something from a scope can recreate its containers.

**A shared network that carries another scope's owner label** is that scope's, whatever the scope file says. Joining it is refused.

### Names and IDs

A scope names a container, a network or an image by:

- its whole name;
- its whole ID;
- at least the first 12 digits of its ID, which is what `docker ps`, `docker network ls` and `docker image ls` print.

This holds wherever a request names one: in its path, its body (`--network`, `--pid container:…`, `--volumes-from`) or its filters. Docker also takes fewer digits, when only one object of the whole host has them. YorvoGate answers those as an object that doesn't exist, whatever Docker has, and says that an ID needs 12.

### Filters

A list or a prune takes the filters Docker 29 has for it. Any other is refused (`query.invalid`), so one that a newer Docker adds stays closed until YorvoGate lists it. YorvoGate reads these first:

| Filter | Of | What it takes |
|---|---|---|
| `before`, `since` | containers | One of the scope's own containers. Any other is answered as one that doesn't exist |
| `before`, `since` | images | An image the scope may inspect. Any other is answered as one that doesn't exist |
| `ancestor`, `before`, `since` | all | At most 100 values, each looked up once |
| `ancestor` | containers | An image the scope may inspect. Any other lists nothing, and so does the ID of an image with no name left, even when a container of the scope's own still runs it |
| `id` | containers | 12 to 64 of an ID's digits. Anything else is refused |

### Query parameters and headers

**Query parameters are an allow-list, and an unlisted one is refused.** Each endpoint forwards the parameters Docker reads for it. Most are Docker's to read (a log's `tail`, a stop's `t`). The policy reads the rest (a create's `name`, a list's `filters`, a pull's `fromImage` and `platform`). One given twice is refused, except `names` on `image.save-many`. Some that Docker reads are refused outright:

| Endpoint | Refused | Why |
|---|---|---|
| containers: start | `checkpoint`, `checkpoint-dir` | Restoring a checkpoint; `checkpoint-dir` names a folder on the host |
| containers: delete | `link` | It removes a legacy link by name, not the container checked |
| images: delete | `platforms` | Docker deletes a platform's content from every image that has it, other scopes' too |
| images: pull | `fromSrc`, `repo`, `message`, `changes` | An import's |
| images: list | `filter` | The filter of API versions before 1.25 |

**Headers are an allow-list, and an unlisted one isn't forwarded.** Docker gets only these, copied from the request:

| Headers | On |
|---|---|
| `User-Agent`, `Accept`, `Accept-Encoding`, `traceparent`, `tracestate`, `baggage` | Every endpoint |
| `X-Registry-Auth` | A pull and a distribution inspection |
| `Upgrade`, `Connection` | Attach and exec start |
| `Sec-WebSocket-Key`, `Sec-WebSocket-Version`, `Sec-WebSocket-Protocol` | `container.attach-websocket` |

- **Any other header** (a proxy's `Via` or `X-Forwarded-For`, a client's `X-Request-Id`) is left out without refusing the request. The decision's log line names it: `headers_not_forwarded` has the first 20, and `headers_not_forwarded_more` how many others. The first time a name is seen on a listener, it's also a warning, for the first 100 names.
- **A listed header given twice,** under any spelling of its name, or longer than its limit is refused.
- **`Content-Type`** is YorvoGate's own, from what it forwards.
- **A trusted listener** forwards the client's headers as they come, YorvoGate's own aside.

## Endpoint groups (trusted listeners)

`read` allows a group's endpoints that change nothing; `write` allows all of them. `_ping` is allowed on every trusted listener, whatever its groups: clients choose their API version from its answer.

| Group | Endpoints |
|---|---|
| `system` | `version`, `info`, `events`, `system/df`; `auth` (write) |
| `containers` | list, create, inspect, logs, stats, start, stop, kill, update, rename, attach, wait, delete, archive… |
| `exec` | exec create, start, resize, inspect |
| `images` | list, pull, inspect, history, tag, push, delete, save, load, search, prune, commit |
| `build` | `/build`, build prune and cancel |
| `networks` | list, create, inspect, connect, disconnect, delete, prune |
| `volumes` | list, create, inspect, update, delete, prune |
| `distribution` | `distribution/{name}/json` |
| `plugins` | every plugin endpoint |
| `swarm` | swarm, nodes, services, tasks, secrets, configs |
| `session` | BuildKit's `/session` and `/grpc` |

An endpoint YorvoGate doesn't know is in no group, and refused on every listener.

## Scope files (scoped listeners)

One file per client: `<scopes>/<name>.json`. This is a scope file that uses most of the fields:

```json
{
  "version": 1,
  "token_sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
  "owner": {"label": "com.docker.compose.project", "value": "jane"},
  "prefixes": ["jane-", "jane_"],
  "images": ["registry.example.com/tenants/jane/"],
  "networks": {"edge-jane": {"aliases": ["jane.example.internal"], "addresses": ["10.213.0.4"]}},
  "builders": ["buildkit-jane"],
  "subnets": ["10.213.0.32/27"]
}
```

Only `version`, `owner` and `prefixes` are needed on a listener with [scope sockets](#scope-sockets). Validate what you write with the [schema](../schemas/yorvogate-scope.v1.schema.json).

| Field | Needed | What it is |
|---|---|---|
| `version` | yes | The format, `1` ([formats and versions](#formats-and-versions)) |
| `owner` | yes | The label, and its value, that marks the scope's objects |
| `prefixes` | yes | What the names of its containers, networks and volumes start with |
| `token_sha256` | on a listener with an address and no client certificates, unless `tokens` has one | The SHA-256 of its token, as 64 lowercase hex digits. The client sends the token itself |
| `tokens` | no | More tokens, each `{"sha256": "<its SHA-256>", "expires": "<RFC 3339, optional>"}`. At most 8, `token_sha256` included, and no digest twice. Past its `expires`, a token is refused like a wrong one, and what it had open ends at the next read ([rotating a token](#rotating-a-token)) |
| `certificates` | no | On an mTLS listener, its client certificates' public keys, each `{"sha256": "<the SHA-256 of the SubjectPublicKeyInfo>"}`, 1 to 8. When listed, only those are the scope ([TLS](#tls-and-client-certificates)) |
| `peer_uids` | no | On a unix address, the user IDs whose connections may be the scope ([peer users](#peer-users)) |
| `images` | no | Its own image namespaces, as prefixes ending with `/`. It may use images there even where the listener protects them |
| `networks` | no | Shared networks it may join besides its own ([shared networks](#shared-networks)) |
| `subnets` | no | The address ranges its networks may use, in CIDR form ([subnets](#subnets)) |
| `builders` | no | Its BuildKit builders, by exact name ([builders](#builders)) |
| `egress` | no | `none`: its containers and builders stay on internal networks ([egress](#egress)) |
| `expires` | no | When the scope ends, in RFC 3339 with its zone: `2026-12-03T14:00:00Z` ([expiring a scope](#expiring-a-scope)) |
| `on_expiry` | no, only with `expires` | `refuse` (the default), or `remove` where the listener allows it ([removal at expiry](#removal-at-expiry)) |

**A restriction with nothing in it is refused** (`[]` or `""`): `certificates`, `peer_uids`, `egress` and `expires`, in `tokens` too. To let nobody in, remove the scope file.

### Writing a scope file

- **Its name:** lowercase letters, digits, `_`, `.` and `-`, up to 63 characters.
- **Its permissions:** a plain file, not a link, that only its owner can write.
- **Write it in one step.** Write `jane.json.new`, then `mv` it to `jane.json`, so YorvoGate never reads half of one.
- **When it counts:** the folders are read every 2 seconds, and at once on `SIGHUP`. To know when a change is in effect, ask for the [scope status](#scope-status).

Each request is decided on the files as last read. A request that's still being answered ends at the next read, streams (attach, exec, followed logs) included, when:

- its scope file is removed or no longer valid;
- the token it came with was replaced, was removed from `tokens`, or is past its `expires`;
- its connection's user is no longer in `peer_uids`.

Another scope's requests go on. A scopes folder that can't be read (an error in the log and in `/readyz`) keeps the scopes it had, and their claims, until it can. `expires` still ends them, and nothing is [removed at expiry](#removal-at-expiry) meanwhile. The other listeners' folders are read as ever.

### The owner label

An object is a scope's by this label only, never by its name. For Compose projects, use `com.docker.compose.project` and the project's name, which Compose sets by itself.

- What a scope creates must carry it, and no other scope's owner label.
- A volume that's made by creating a container gets the label from YorvoGate, whether a mount or a bind (`docker run -v name:/path`) names it. Docker then shows that bind among the container's mounts.
- An anonymous volume (`-v /path`, an image's `VOLUME`) isn't labeled.
- A bind with an SELinux mode (`:z`, `:Z`), which no mount can say, is refused when its volume doesn't exist. Create the volume first.

### Prefixes and nested names

Each prefix ends with `-`, `_` or `.`, so `jane-` never matches `janet-…`. A container may also take the name Compose gives one it recreates, 12 hex digits and `_` before one of the scope's names (`f5dba3e4fa27_jane-php-1`). So no prefix may start with 12 hex digits and `_`.

**Names may nest,** as Compose projects' do. A name belongs to the scope with the **longest** prefix it starts with. With the scopes `jane` and `jane-blog`:

| The name | Is |
|---|---|
| `jane-web-1` | `jane`'s |
| `jane-blog-php-1`, `jane-blog_default` | `jane-blog`'s. `jane` can't create them |
| `jane-BLOG-php-1` | Nobody's to create. Docker's DNS doesn't tell cases apart, so another scope's prefix covers a name in any case, while a scope's own must match as written |

Image namespaces nest the same way.

One case is left to the orchestrator. If `jane` has a Compose service named `blog-php` before the scope `jane-blog` exists, its container `jane-blog-php-1` is `jane`'s, and `jane-blog`'s project can't take that name later. Nothing crosses between the scopes, since ownership is by label, but it denies service. An orchestrator that lets tenants pick nested names should refuse dashes in service names.

### Claims: what two scopes may not share

A scope's owner label, prefixes, image namespaces and builders are its **claims**. No other scope may have one of them. This holds across every scoped listener, as if all scope files were in one folder, because they share one Docker.

- **The scope that had it first keeps it,** and the other is refused: its requests fail. Two new scopes that collide are both refused, and so are two at a start without a [state file](#the-state-file). Files' times play no part. `yorvogate check` names every scope it refuses, and why.
- **A file that isn't valid is refused alone.** Its requests fail and its socket closes. The other scopes keep working, and YorvoGate keeps running.
- **A refused scope keeps its claims.** What it last had while valid stays its own, so while `jane-blog.json` is half-written, `jane` can't create `jane-blog-php-1` or tag over `quire-sites/jane/blog/`. Its claims go when its file does. With a [state file](#the-state-file) they're held across restarts too. Without one, a file that isn't valid when YorvoGate starts claims nothing until it's fixed.
- **The same scope name on two listeners is one scope,** with one owner label (one folder served by token and by socket, for example). Where its files in two folders give different owners, the one whose owner it had keeps working and the other is refused. Both are when neither had it. To change such a scope's owner, change both files. Until the second agrees, the one changed first is refused, with the scope's requests on that listener.

### Shared networks

`networks` lists networks the scope may join besides its own. Each has the `aliases` it may take there and the `addresses` it may ask for, none if left out:

```json
"networks": {"edge-jane": {"aliases": ["jane.example.internal"], "addresses": ["10.213.0.4"]}}
```

**How an alias is written.** As Docker's DNS keeps it: lowercase letters, digits, `-` and `_` (Compose's `demo_x-php-1`), in labels of 1 to 63 characters separated by `.`, 253 in all. A container may take it in any case (`WEB` is `web` to Docker), never with a trailing dot (`web.` is another name to Docker). No label of an alias may have a container ID's form (12 hex digits).

**Whose an alias is:**

| The alias | Is |
|---|---|
| Has a dot: `jane.example.internal` | The scope's on that network. Another scope that lists it there collides |
| Is under a scope's prefix: `jane-web-1` | That scope's container's name. No other scope may list it |
| Is bare: `web`, a Compose service's name | Shared. Never route by it ([threat model](threat-model.md#names-on-shared-networks)) |

**A hostname is a DNS name too,** on every network the container joins. So on a shared network it's one of the scope's names (under its prefixes) or one of its aliases there, or it's left unset (Docker then makes it the container's short ID). Otherwise the create, or the connect, is refused (`policy.network`). On the scope's own networks, hostnames and aliases are free.

**Compose's one-off containers.** Compose gives each container its own name as an alias on every network it joins. `compose run` picks random names (`demo-php-run-1a2b3c4d5e6f`), so a one-off on a shared network is refused (`policy.network`), unless it runs with a fixed `--name` that the scope lists among the network's aliases.

### Subnets

With `subnets`, each network the scope creates names its subnet, inside one of these. Without `subnets`, its networks name no addresses, and Docker picks from its own pools: a request with a subnet, an address range, a gateway or an auxiliary address is refused (`policy.network`).

List only ranges that nothing else uses, on the host or on the networks it reaches. Docker routes the host's own traffic for a network's subnet to that network.

### An object two scopes' labels mark

Scopes may have owner labels with different keys, so an object can carry two scopes' labels. It's then **no scope's own**: neither scope can inspect it, use it, list it, count it or prune it, and it's removed through a trusted listener or Docker itself.

A scope can't label what it creates as another scope's, but YorvoGate knows only the scopes there are: a label for a scope that comes later is allowed (with `example.ci.job` as a key, `job-9` before job 9 starts). From the moment that scope's file is valid, the object is neither's. It's in the maker's [`taken`](#scope-status), so you can find it.

Docker prunes by label, so before a prune YorvoGate looks up what the scope's label marks, and has Docker skip what another scope's marks too. Docker can skip by one label only. When no one label is on all of those objects, or the request has a `label!` filter of its own, the prune is refused (`scope.object-not-own`) and nothing is removed. One scope can't block another's prunes this way, since what it makes carries its own label, and YorvoGate reads those objects one at a time, however many and however large they are (a prune waits while it does). Two scopes together can, and so can an orchestrator. Scopes whose owner labels all have the same key never meet this: an object has one value for a key.

### An image too large to list

Docker lists every image of the host with its labels, and a pulled image's labels may be of any size. An image whose entry in that list is over 1 MiB is left out of every scope's image list, and of the image count in `/info`, whoever's it is, so that one image can't fail them all, nor fill YorvoGate's memory. Nothing else changes for the others.

A scope can't use an image that large either: YorvoGate doesn't read an image's inspection over 1 MiB, so every request that has to check one (creating a container from it, inspecting it, tagging, pushing or saving it) is refused with `daemon.answer-too-large`, even where Docker itself would run it. Nearly all of an image's size here is its labels: an ordinary image's entry is a few KiB.

Each list or `/info` that left one out logs a warning, `images left out`, with `images_left_out`, how many. To find them, ask Docker itself, on the host:

```
sudo curl -s --unix-socket /var/run/docker.sock http://docker/images/json \
  | jq -r '.[] | select((tostring | utf8bytelength) > 1000000) | "\(.Id) \(.RepoTags // [] | join(" "))"'
```

Then remove each with `docker rmi <its ID>` (with `-f` when it has several names). Docker writes each `<`, `>` and `&` of a label as six bytes, which `jq` counts as one: when it finds none, look for a smaller size.

## Log options

A container's log options are checked for the driver its logs go to: the one it names, or Docker's default.

An option's value may be a secret (a driver's token), so a refusal names the option, never its value nor the values the listener allows.

- Every driver takes `mode`, `tag`, `labels`, `labels-regex`, `env` and `env-regex`, and `max-buffer-size` up to `max_log_buffer` (4 MiB unless set): with `mode: non-blocking`, that buffer is in Docker's own memory, outside every container's limits.
- `json-file` and `local` take `max-size`, `max-file` and `compress` too, and no other. `none` takes none.
- Any other driver a listener allows (`log_drivers`) takes its other options only with a value its `log_options` lists, exactly: `syslog-address: [udp://10.0.0.9:514]`, so a scope can't point Docker at an address of its choosing. What a container leaves out is Docker's (its `log-opts`), which are yours.
- Logs take Docker's disk: `json-file` without `max-size` and `max-file` grows as a container writes, as its writable layer does.

## Egress

A container reaches outside as soon as one of its networks has a gateway, and Docker's resolver forwards outside names only then. A scope with `"egress": "none"` (or on a listener with `containers.egress: none`) is kept off every network with a way out:

- **It creates only internal networks** (`Internal`, Compose's `networks.<name>.internal: true`): any other is refused.
- **Its containers join only internal networks**, its own and the shared ones its scope names alike, checked as Docker has them when a container is created or connected. `NetworkMode: none` is allowed, and so is another of its containers' network (`container:<name>`) when that one's networks are internal.
- **What was made before doesn't run again with a way out.** A container on a network that isn't internal can't be started, restarted, unpaused, attached to or exec'd into: disconnect it from that network, or recreate it. It can still be inspected, read, stopped, killed and removed. What's already running inside one keeps its way out, though: when a scope becomes egress-free, YorvoGate logs each of its running containers on a network that isn't internal, and `yorvogate check --docker` lists them. **Turning `egress: none` on means disconnecting or recreating those containers.**
- **Its builders are on internal networks only, or none.** A builder's `FROM` and `RUN` then fetch through a proxy: give BuildKit `HTTP_PROXY` and `HTTPS_PROXY` naming it.

The way out, when there's one, is a proxy the orchestrator runs: on a shared internal network the scope names, and on a network of its own with a way out that the scope never joins. **The proxy's allowlist is then the scope's egress policy.** Everything on a shared internal network reaches everything else on it, other scopes' containers too, so give each egress-free scope its own, or trust what shares it.

## How a client names its scope

With [scope sockets](#scope-sockets), the socket says it. With [mTLS](#tls-and-client-certificates), the certificate does. On any other scoped listener, each request carries the scope's name and its token, in two headers. The Docker CLI and Compose send them from `config.json`, in the folder `DOCKER_CONFIG` names:

```json
{"HttpHeaders": {"X-YorvoGate-Scope": "jane", "X-YorvoGate-Token": "<the token>"}}
```

To make a token and the digest for its scope file:

```sh
openssl rand -hex 32 > jane.token
tr -d '\n' < jane.token | sha256sum
```

The digest is `token_sha256`, and the token goes to the client alone. To take a token from a client, replace its digest in the scope file: what the token had open ends at the next read.

### Rotating a token

A scope's token is compared with every one it has, in constant time, and always with 8, so a request's time doesn't say which matched, nor how many a scope has. To rotate one without a moment where the client is refused:

1. Add the new token's digest to `tokens`, and give the old one an `expires` (or leave it as `token_sha256`).
2. Give the client the new token.
3. Remove the old one. What it still had open ends at the next read.

`yorvogate check`, and a running gate's log once each, name a scope's tokens that have expired (they're kept in the file, and refused: remove them) and those expiring within 7 days, by the first 12 digits of their digest.

### Expiring a scope

A scope for a session of known length, such as an agent's, can say when it ends: `"expires": "2026-12-03T14:00:00Z"`. From that instant:

- Every request of the scope is refused with `scope.expired` (403), `_ping` included, whichever way it authenticates. It's checked at each request, to the instant.
- Its requests being answered end, streams included, and its socket closes on a [scope-sockets](#scope-sockets) listener. YorvoGate reads the scope files at the expiry for this, not at its next scan. The log says `scope expired` once, with `listener`, `scope` and `expires`.
- Its objects stay. Remove them through a trusted listener, then remove the scope file.
- **The scope keeps its claims** for as long as its file is there: its owner label, prefixes, image namespaces and builders stay its own, so no other scope can take a name whose object may still be there. Removing the file releases them, as for any scope.

A file whose `expires` has already passed is valid, and its scope is expired from the start. Writing a later `expires` brings the scope back at the next read. The [scope status](#scope-status) says when a scope expires and whether it has. `expires` follows the host's clock: a clock set forward ends a scope early.

### Removal at expiry

With `"on_expiry": "remove"`, YorvoGate also removes the scope's containers, networks and volumes at its expiry. A scope file may ask for it only on a listener with `expiry_removal: true`, and only where every listener serving its folder has it; elsewhere the file is refused, saying why. That keeps a wrong `expires` in a long-lived scope's file from removing anything on a listener that never meant to. `expiry_removal` needs a [`state_file`](#the-state-file), and a reload may turn it on or off.

- **When:** once the scope's requests in flight have ended, or 30 seconds after the expiry, whichever comes first.
- **`removed` is said only when nothing more can come.** Docker finishes a create (of a container, a network or a volume) even if the client that sent it has gone, so YorvoGate goes on waiting for Docker's answer to each one it sent. Until they're all answered, `phase` stays `removing` with `left` 0, however long that takes, and the log says `scope removal waits`, with `reason`. What such a create makes is removed too. A create Docker dropped without an answer counts for 30 seconds more. So does every create an earlier YorvoGate process sent: after a start, no scope is `removed` for 30 seconds. An object made later than that, or by a create that didn't go through YorvoGate, isn't found.
- **What:** its containers (stopped, then removed with their anonymous volumes), then its networks, then its volumes. Each is listed by the scope's owner label and removed only if it also has no other scope's owner label, its name is the scope's (under its prefixes, or Compose's name for a recreated container), and it isn't one of the scope's builders. That's never more than the scope could have removed with its own requests, and less where ownership is unclear: an object created through a trusted listener with the scope's label and another name stays, and so does one two scopes' labels mark.
- **How long its containers may take to stop:** 30 seconds for all of them together, from the start of the removal. At most 8 are stopped at once, each with up to 10 seconds as `docker stop` gives it. Once the 30 seconds are over, the rest are killed, however many there are, so a scope can't run on by having many. A removal that tries again gives no more time; one that YorvoGate's restart starts again does. A container that needs longer to end cleanly must be stopped before its scope expires.
- **What stays:** images, builders and build cache. A network or volume another scope's container still uses is never forced: it's tried again, after 1, 2, 4 seconds and so on, then every minute, until it's free.
- **Once started, it's kept:** the state file records that the removal started before anything is removed. From then on the scope stays expired whatever its file says next, across reloads and restarts, until its file is removed and YorvoGate has read the folder without it. A start runs an unfinished removal again, if the scope's file still asks for it.
- **Only by the file it has now:** nothing is removed unless the scope's file, as last read, has an `expires` that has passed and `on_expiry: remove`. The record of a removal that started isn't enough. So a later `expires`, or a new file under the same name, stops an unfinished removal: what's left stays, the scope stays expired, and the log says `scope removal stopped`, with `reason`. For a new scope of that name, remove the file, wait until the scope's [status](#scope-status) is `unknown`, then write it again.
- **Turned off** (`expiry_removal: false` by a reload), a removal stops at the next object (the containers being stopped then are still removed), and the files that ask for removal are refused.
- **Logged:** each object removed is a `removed` line with `scope`, `kind`, `id`, `name` and `by: "expiry"`, and each that couldn't be is `not removed`, with `error`. A pass that left something, or failed, is `scope removal`, with `retry_in` and, once a pass has ended, `left`. The end is `scope removed`, with how many `containers`, `networks` and `volumes`. `yorvogate_expiry_removals_total` counts them.
- **Waiting for it:** the [scope status](#scope-status) gives the removal's `phase`. Ask with `phase=removed` to wait until nothing of the scope is left, then remove its file.

### Peer users

On a listener with a unix `address`, the kernel knows which user connected (`SO_PEERCRED`). A scope file's `peer_uids: [1000, …]` makes its token the scope only over a connection from one of those users. A request from another, its token proved, is refused naming its user. YorvoGate reads it once per connection, when the connection is made. A listener's `require_peer_uids: true` makes every scope on it list them, and a scope file without them is refused.

`peer_uids` is only for scopes whose folder is served by unix addresses alone. On a TCP listener there's no peer user, and on [scope sockets](#scope-sockets) the socket's own permissions decide who connects, so a scope file there that lists them is refused, not silently ignored. A user ID is only as distinct as the host's users: UID 0 can be anyone, and a connection handed to another process keeps the user that made it (see the [threat model](threat-model.md)).

## Scope status

An orchestrator that writes or removes a scope file can ask YorvoGate when it's in effect, rather than sleep and hope. Only a trusted listener answers, never a scoped listener or a scope's socket:

```
GET /_yorvogate/v1/scopes/<name>?listener=<scoped listener>
GET /_yorvogate/v1/scopes/<name>?listener=<scoped listener>&sha256=<the file's SHA-256>
GET /_yorvogate/v1/scopes/<name>?listener=<scoped listener>&absent
```

`listener` may be left out where there is one scoped listener.

**Example.** Write `jane.json`, then wait until YorvoGate has read that very file. It's in effect only if the answer's `state` is `loaded`, because a refused file matches too:

```sh
mv jane.json.new /etc/yorvogate/sites/jane.json
sum=$(sha256sum /etc/yorvogate/sites/jane.json | cut -d' ' -f1)
curl -fsS --unix-socket /run/yorvogate/orchestrator.sock \
  "http://gate/_yorvogate/v1/scopes/jane?listener=sites&sha256=$sum"
```

```
{"version": 1, "generation": 12, "listener": "sites", "scope": "jane", "file_sha256": "…", "state": "loaded", "matched": true}
```

| To wait for | Ask with | It matches when |
|---|---|---|
| A file you wrote | `sha256=<its SHA-256>` | The listener's file for the scope is that one, whatever its state |
| A file you removed | `absent` | The scope has no file (`unknown`) |
| A phase of its expiry, such as the end of a removal | `phase=<phase>`: `phase=removed` | The scope's `expiry.phase` is that one. With `sha256` too, the file must be that one as well |

With one of these, a request waits 10 seconds at most, and YorvoGate reads the folders at once for it. Without, it's answered at once, with no `matched`. **A match answers 200 with `"matched": true`. A wait that ends without one answers 408 with `"matched": false`:** treat it as a failure, never as the state you waited for.

**The answer's fields** ([schema](../schemas/yorvogate-scope-status.v1.schema.json)):

| Field | Meaning |
|---|---|
| `state` | See below |
| `reason` | Why it's refused or reserved |
| `file_sha256` | The SHA-256 of the scope file the state is about, a refused one included |
| `generation` | Counts the snapshots of the scope files since the start. For information: it's no proof that a write is in one |
| `expiry` | For a scope whose file has `expires` |
| `socket_error` | On a listener with scope sockets, why the scope's socket couldn't be opened. YorvoGate tries again each time it reads the files. A request that waits doesn't match while it's there: it ends in 408, saying so |
| `taken` | Names of the scope's that another owner's objects have |
| `withdrawn` | The scope's own containers that may not start again |

The last four are there only when `state` is `loaded` and there's something to say. The answer is open for additions, so ignore fields you don't know, and validate with the schema of the release you run.

**`state`:**

| State | Meaning |
|---|---|
| `loaded` | In effect. With scope sockets, its socket was open when the files were last read, unless `socket_error` is there. An expired scope stays `loaded`, since it keeps its claims, but its socket is closed |
| `refused` | Its file isn't valid, or collides, and it holds no claims |
| `reserved` | Refused, but the claims it last had while valid are held for it |
| `unknown` | It has no file |

**`expiry`:** `{"at": "<UTC>", "on_expiry": "refuse", "phase": "active"}`. `phase` is an open list:

| Phase | Meaning |
|---|---|
| `active` | Before the expiry |
| `expired` | From the expiry on |
| `removing` | With `on_expiry: remove`: its objects are being removed |
| `retrying` | Something was left, or a pass over its objects failed |
| `removed` | Nothing of it is left |
| `stopped` | Its listener no longer allows removal, or its file no longer asks for it |

While it's `removing` or `retrying`, `left` says how many objects the last pass left. It isn't there until a pass has ended, and a restart of YorvoGate starts over.

**`taken`: a conflict to stop on, not a state to wait out.** It lists the containers, networks and volumes under the scope's prefixes that carry another owner's label, each with its `kind`, `name` and `owner` (`scope <name>`, or `<label>=<value>` of an owner no scope has now). Names are compared in any case.

- **How it happens.** Another scope made them before this one's file was valid: a shorter prefix's scope while this one didn't exist yet (`jane` created `jane-shop-web-1` before the site `jane-shop`), or a scope since removed.
- **What it means.** The scope can't create those names: its create is refused as taken (409), without saying whose.
- **What to do.** It doesn't clear by itself. Decide what to do with the other owner's objects, through a trusted listener, or give the scope other names.
- The kinds `hostname` and `alias` are names that another owner's container has on one of the scope's shared networks (`network`). Docker's DNS answers them there with that container.
- An object the scope made itself can be here too, when another scope's owner label marks it as well. [It's neither's](#an-object-two-scopes-labels-mark) until you remove it.
- If the names can't be listed, the answer is 502, never one without them. `check --docker` warns of them too.

**`withdrawn`** lists the scope's own containers that have on their networks what it may not have now ([what a container has on its networks](#what-a-container-has-on-its-networks)), stopped ones included. Each has its `container` and what it `has`, in words to show and not to match on. The scope can't start them again, but Docker itself does where they have a restart policy. Have the scope recreate them. If what a running one has must end now, stop it, or disconnect it through a trusted listener.

## Builders

A scope builds images through a BuildKit builder that the orchestrator runs for it: a container named in the scope's `builders`. The scope reaches BuildKit through it, and nothing more. Setting one up takes three steps: [run the builder](#run-the-builder), [load its AppArmor profile](#the-apparmor-profile) where the host needs it, and [build through the scope](#build-through-the-scope).

**Its name** is exact (no wildcard), is one scope's only, and is outside every scope's prefixes: `buildkit-jane`, not `jane-buildkit`. A name that a prefix covers is a container's of that scope, and the file is refused.

### Run the builder

The orchestrator creates it on its trusted listener, with BuildKit's rootless image, pinned. buildx's `docker-container` driver can't be used here: it always makes privileged builders.

```sh
docker run -d --name buildkit-jane \
  --security-opt seccomp=unconfined \
  --security-opt apparmor=yorvogate-buildkit-rootless \
  --security-opt systempaths=unconfined \
  --security-opt no-new-privileges=false \
  -v buildkit-jane-state:/home/user/.local/share/buildkit \
  moby/buildkit:v0.34.0-rootless@sha256:65eca3c01cd1180c8f64565c4e3c5983af5145818b0e6fa863385d099eb73855
```

These options widen the kernel's attack surface for a process without privileges or capabilities. That's the accepted risk of builds on a shared kernel.

`no-new-privileges=false` is there for a hardened daemon (CIS: `"no-new-privileges": true` in daemon.json), which runs every container with `no-new-privileges` unless it opts out. Rootless BuildKit can't map its users under it (`newuidmap: Could not set caps`). Elsewhere it changes nothing. A builder with `no-new-privileges` itself is refused, since it couldn't start.

### The AppArmor profile

On Ubuntu 24.04 and later, AppArmor restricts unprivileged user namespaces (`kernel.apparmor_restrict_unprivileged_userns=1`), and rootless BuildKit doesn't start under `apparmor=unconfined`. Load YorvoGate's profile for it, `yorvogate-buildkit-rootless`, and list it in the listener's `builder_apparmor_profiles`. It grants only `userns`, which is all the restriction takes away:

```
abi <abi/4.0>,
include <tunables/global>

profile yorvogate-buildkit-rootless flags=(unconfined) {
  userns,
}
```

Each release carries it, in its signed `SHA256SUMS`. Take the copy of the version you run:

```sh
version=1.0.0
base=https://github.com/yorvolabs/yorvogate/releases/download/v$version
curl -fsSLO "$base/yorvogate-buildkit-rootless" -O "$base/SHA256SUMS" -O "$base/SHA256SUMS.sigstore.json"
# check SHA256SUMS's signature as the install guide shows, then:
sha256sum --check --ignore-missing SHA256SUMS
sudo install -m 0644 yorvogate-buildkit-rootless /etc/apparmor.d/
sudo apparmor_parser -r /etc/apparmor.d/yorvogate-buildkit-rootless
```

It's also in the repo, at [`examples/apparmor/yorvogate-buildkit-rootless`](../examples/apparmor/yorvogate-buildkit-rootless). Prefer it to setting that sysctl to 0, which lifts the restriction for every process on the host.

### Build through the scope

The scope uses buildx's `remote` driver, on its own [socket](#scope-sockets), because buildx sends no header tokens on its own connections. In the scope's `DOCKER_CONFIG`, make a context whose endpoint is the scope's socket. It must be both the current context and the builder's, since `--load` sends the image to the current endpoint, where `image.load` checks its names against the scope's `images`:

```sh
export DOCKER_CONFIG=/srv/scopes/jane/docker
docker context create scope --docker host=unix:///run/yorvogate/sites/jane.sock
docker context use scope
docker buildx create --name jane --driver remote 'docker-container://buildkit-jane?context=scope'
docker buildx build --builder jane --load -t registry.example.com/tenants/jane/app:1 .
```

### What is checked

**What the scope may do with it:** inspect it, create an exec of exactly `buildctl dial-stdio` (no user, environment, working directory or TTY), and start that exec. That's all buildx's `remote` driver sends. Everything else is refused: other commands, exec resize and inspect, archive, attach, logs, start, stop, delete, and joining its namespaces or volumes (`PidMode`, `IpcMode`, `NetworkMode: container:…`, `VolumesFrom`). A builder is never one of the scope's own containers, whatever its labels.

**How it must be configured.** YorvoGate inspects the builder on each use, and refuses the use otherwise, naming what failed:

- **Privileges:** not privileged, no added capabilities, no devices, device requests or device cgroup rules.
- **Its user:** numeric and not root's, from 1 to 2147483647, with or without a group. `moby/buildkit:<version>-rootless` runs as `1000:1000`. A user's name is refused, because the image says which ID it has.
- **Runtime:** Docker's default, or one of the listener's `runtimes`. No annotations (`--annotation`), which a runtime may act on.
- **Storage:** volumes and tmpfs only, no binds or host paths. Each volume is a plain `local` one without driver options (one with `type=none,o=bind,device=…` is a host path).
- **Isolation:** no host namespaces (PID, IPC, UTS, user, cgroup, network `host`), and none of another container's, nor its cgroup. No legacy links, published ports or `Sysctls`.
- **Security options:** only `seccomp=unconfined`, `systempaths=unconfined`, `no-new-privileges=false`, and `apparmor=<a profile in the listener's builder_apparmor_profiles>`. YorvoGate sees only a profile's name, so you vouch for each name you list. `apparmor=unconfined` is accepted only if it's listed.

`allow_privileged_builders: true` accepts any builder. A privileged builder is root on the host for whoever can exec into it: never use it for tenants.

## The state file

`state_file` (optional) is where YorvoGate keeps each scope's last valid claims (owner label, prefixes, image namespaces, builders), so they're held across restarts. It's YorvoGate's own file: written at once (a new file renamed over it), readable by its owner only, in a folder YorvoGate can write. It must be outside every scopes folder, where whoever writes scope files can't write it.

- It only keeps names from other scopes. It's read only to refuse a scope a name, label or image another scope held, never to let a scope do anything its own file doesn't allow: an edited state file can deny a scope names, never give one any.
- A record goes when its scope file does. While a scopes folder that didn't exist at the start still can't be read, every record is kept.
- It also records each scope whose [removal at expiry](#removal-at-expiry) has started, so the scope stays expired across restarts. The record goes when the scope's file does.
- Its format is version 2. A version 1 file (YorvoGate 0.4 and earlier) isn't trusted and holds nothing: only the claims of scope files that aren't valid at the upgrade are lost, so run `yorvogate check` first and fix what it refuses.
- A later release may add fields to version 2, and only fields that keep more out of other scopes' reach. A build that doesn't know a field keeps it: it writes the field back as it was, doesn't act on it, and names it once in the log (`state file`, at INFO, with `kept`). So after a rollback and a return, the later release finds what it wrote. Before 1.0, a field a build didn't know made the whole file hold nothing. Unlike the state file, the configuration and scope files still refuse a field they don't know.
- A state file that's missing, or that YorvoGate can't trust (others can write it, or it isn't valid), holds nothing. `yorvogate check` and the logs say so, and `check` warns when there's no `state_file` at all. The log's `state file` line is an error, except for a file an earlier release wrote in a format this one replaces (`version 1 isn't one this build reads (2)`): that's the one-time change an upgrade's notes announce, logged as a warning, and the file is written again in the new format.

## The image spool

A scope's image archive is kept on disk while it's checked, then forwarded from there. Every load, every scope's on every listener together, shares one spool, so no scope can take the disk, memory or CPU the others need:

- **Its folder** (`spool.dir`). It must be on disk, not a tmpfs, and YorvoGate's own: it's made (0700) at the start, and what a previous run left there is removed. By default it's `spool/` beside `state_file`, so the state file's volume holds it, else `/var/lib/yorvogate/spool`. `serve` doesn't start, and `check` refuses, when it can't be made or written and a scoped listener could load images. With `read_only: true`, mount a volume there or at the state file's folder.
- **Its bytes** (`spool.limit`, by default `load_limit`): what every load in flight keeps there together, taken as the archive comes, whatever size the client announces. One load may take it all while no other needs it. When another scope's load doesn't fit, the upload of a scope that holds over half of it is ended (503, `load.spool-full`, `Retry-After`) and the other goes on; a load whose archive is all in isn't. A load that still doesn't fit is refused with the same 503, which can be midway through its upload. One that could never fit, larger than `spool.limit` by itself, is refused with 413. `load_limit` bounds one archive, `spool.limit` all of them: with both at 8 GiB, one 8 GiB load or several smaller ones run at once.
- **Its turns** (`spool.loads`, by default half the CPUs, at least one): how many loads are checked and forwarded to Docker at once. A load takes its turn once its archive is all in, so a slow upload holds none, and waits for it at most 10 minutes. A scope has one load at a time: its next waits at most 30 seconds, having read nothing. After either wait it's refused with 503 (`load.busy`) and `Retry-After`.
- **What an archive decompresses to.** A gzip or bzip2 archive is refused (413) once it has decompressed to more than `spool.ratio` times its own size (by default 16, at least 64 MiB; 0 turns it off), or to more than `spool.unpacked` (by default 4 × `load_limit`), and once it has more than 10,000 entries. It's refused as soon as it passes them, before any name is checked. A `docker save` gzipped is a few times its size, so only an archive built to decompress far (or an image of mostly empty files: raise `spool.ratio`) is refused.
- **Time.** An upload that sends nothing for 60 seconds, or under 1 MiB in a minute, is ended (400, `load.stalled`), and checking an archive may take at most 10 minutes. The check ends when its client goes. Each time, its file, bytes and turn are freed.
- **In a small container** (a memory limit of a few hundred MiB), set `GOMEMLIMIT` to about 80% of it (`GOMEMLIMIT: 200MiB` under `mem_limit: 256m`): YorvoGate's runtime then collects garbage sooner rather than reach the limit while loads are read, each of which takes up to about 16 MiB at once.

## Limits

One scope can't starve the others. On a scoped listener each scope may hold only so much, and every scoped listener's connections together are bounded:

```yaml
version: 1
upstream: unix:///var/run/docker.sock
state_file: /var/lib/yorvogate/state.json
limits:
  connections: 4096   # every scoped listener's connections together (the default)
listeners:
  - name: tenants
    address: tcp://127.0.0.1:2376
    mode: scoped
    scopes: /etc/yorvogate/tenants
    limits:
      connections: 64 # one scope's open connections (the default)
      requests: 64    # one scope's requests in flight, streams included (the default)
```

| Limit | Default | Bounds | Past it |
|---|---|---|---|
| `limits.requests`, on a listener | 64 | One scope's requests being decided or answered, open streams included | 429, `scope.too-many-requests`, with `Retry-After` |
| `limits.connections`, on a listener | 64 | One scope's open connections | 429, `scope.too-many-connections`, and the connection is closed. On `scope_sockets`, the next one waits |
| `limits.connections`, at the top level | 4096 | Every scoped listener's connections together | A new connection on any scoped listener waits until one closes |
| Not a setting | 256 | Connections that haven't authenticated yet, on a token or mTLS listener | New connections wait. A scope's open ones don't count here |
| Not a setting | 256 | All connections of a trusted listener, and of the admin listener, each | New connections wait |

- **How many requests a project needs.** A Compose project's `up` has about one request per service in flight at once, plus `logs -f` and `events`. `yorvogate_requests_in_flight` (by scope with `admin.scope_labels`) shows a real peak. Set the limit together with the container's memory limit, since an answer being read takes the gate memory ([how much](threat-model.md#resource-use)).
- **Streams count for as long as they're open:** attach, exec, followed logs, events, a pull's progress. So does an upload that trickles in. The 60-second stall on an image archive, or an archive put into a container, ends only a body that stops arriving.
- **A connection belongs to one scope.** On a token or mTLS listener, it's the scope's of its first authenticated request. A request on it with another scope's credentials is refused (`scope.connection-bound`), and the connection closed.
- **You can still reach YorvoGate when scopes hold every connection.** Trusted listeners and the admin listener aren't counted in the 4096, so `/readyz`, `/metrics` and an operator's listener are answered.
- **Changing them.** A listener's `limits` change with a [reload](#reloading-the-configuration): a lowered limit applies to the next request, and those in flight finish. The top level's needs a restart.

**File descriptors.** YorvoGate needs one for each scope's socket and each listener, one waiting connection per scoped listener (each scope's socket), `limits.connections` + 256 × (trusted listeners + admin) for what it serves, and as many again to Docker. At 10,000 scopes with the defaults, that's about 10,000 + 10,000 + 2 × 4,096. Give the process a limit well above it. Go raises its soft limit to the hard one, and a container's default hard limit is far higher.

## Asking a person

A scoped listener may let a person approve, one request at a time, what its policy refuses: a capability such as `NET_ADMIN`, more memory or processes than `max_memory` and `max_pids`, or a pull from a registry `pulls` doesn't list. An agent meets needs a static policy didn't foresee. Asking keeps the policy as it is for everyone, and lets one request through, once, after a person has seen what it does.

```yaml
version: 1
upstream: unix:///var/run/docker.sock
state_file: /var/lib/yorvogate/state.json
listeners:
  - name: sandbox
    address: unix:///run/yorvogate/sandbox.sock
    socket_group: agents
    mode: scoped
    scopes: /etc/yorvogate/agents
    containers: {capabilities: [], max_memory: 1073741824, max_pids: 256}
    pulls: {registries: [ghcr.io]}
    approvable:                     # what a person may approve beyond the policy above
      capabilities: [NET_ADMIN, NET_RAW]
      max_memory: 8589934592        # a memory limit up to this, on approval
      max_pids: 4096
      registries: [docker.io]       # pulls from here, on approval
    approvals:
      hold: 30s                     # how long a request waits for an answer (0s to 60s; 30s by default)
      lifetime: 10m                 # how long an ask, and then its approval, lasts (1m to 1h; 10m by default)
      pending: 4                    # a scope's asks waiting at once (1 to 16; 4 by default)
      webhook:                      # optional: where each new ask is posted, signed
        url: https://approvals.example.internal/yorvogate
        secret_file: /etc/yorvogate/webhook.key
admin:
  address: unix:///run/yorvogate/admin.sock   # approvals need the admin listener on a unix socket
  socket_group: monitoring                     # who may connect: monitoring, and those who approve
  approver_uids: [1000]                        # who may see and answer asks (root alone if it isn't set)
```

### What may be approved

`approvable` is a second policy, wider and bounded. A request that breaks the listener's policy but keeps within `approvable` is asked. Anything beyond `approvable` is refused, as without it, and nothing is asked. A request with any other problem (privileged, a host path or namespace, a device, another scope's object, a security option, a mount, a network…) is refused without asking, even if its other problems are approvable: a person is never asked to approve half a request.

- `capabilities` (optional): capabilities that may be added on approval. Only these can ever be approvable, each because what it gives stays in the container's own namespaces and cgroup: `NET_ADMIN`, `NET_RAW`, `NET_BROADCAST`, `IPC_LOCK`, `SYS_NICE`, `SYS_RESOURCE`, `LINUX_IMMUTABLE`. Any other (`SYS_ADMIN`, `SYS_PTRACE`, `SYS_MODULE`, `SYS_TIME`, and any a newer kernel adds) can never be approved, and `check` refuses it. One `containers.capabilities` allows already is refused too.
- `max_memory`, `max_pids` (optional): the largest limits on approval. Each needs the listener's own (`containers.max_memory`, `containers.max_pids`), and must be above it. A limit is still required: a container without one is refused, not asked.
- `registries` (optional): registries a pull may reach on approval, besides `pulls.registries`.

Only a container's create and update, and a pull, are ever asked. Everything else is allowed or refused as without `approvable`.

### An ask

The answer to an asked request is a refusal (403, `approval.pending`) with the ask's id, after waiting up to `hold` for an answer:

```
{"message": "yorvogate: this request needs a person's approval (ask 4zq…): container.create: adding the capability NET_ADMIN isn't allowed (allowed: none)", "code": "approval.pending", "refusal_version": 1,
 "problems": [{"code": "policy.capability", "in": "body", "field": "HostConfig.CapAdd[0]", "allowed": {"kind": "unset"}, "message": "…"}],
 "approval": {"id": "4zq…", "state": "pending", "expires": "2026-12-04T10:20:00Z"}}
```

- **Approved within the hold:** the request runs, and its client sees Docker's answer as for any request.
- **Approved later:** send the same request again, within `lifetime`. It runs once.
- **Denied:** 403, `approval.denied`. The same request is denied again until the ask's `expires`; after it, it's asked again.
- **Too many:** a scope has at most `pending` asks waiting, and YorvoGate 256 in all, waiting or approved. Once half of those are taken, a scope that has one gets no other, so a few scopes can't take them all. One more is refused (429, `approval.too-many`, `Retry-After`).
- The same request sent again while its ask waits is the same ask, not a new one. A held request counts in its scope's `limits.requests`.

### What an approval covers

**One request, byte for byte.** An ask is for its request's key: the HMAC-SHA-256 of what YorvoGate would forward to Docker (the listener, its policy, the scope and its file's SHA-256, the method, endpoint, path, query and registry credentials, and the body YorvoGate re-encodes from the checked request), each field given with its length, under a secret YorvoGate makes at random when it starts and never writes anywhere. A key logged or shown can't be recomputed from what's known of a request, so it says nothing of its registry credentials. So:

- an approval runs only that request. Another body byte, query parameter, path, scope or listener is another ask;
- **it runs once.** It's used as the request is forwarded, before Docker answers. If Docker then fails, a new approval is needed;
- a request approved while it waits is decided again before it runs, on the configuration, the scope's file and Docker's defaults in effect by then, and runs only if it would forward exactly what was approved. Docker's state can change in the meantime (a network removed, a name taken): then it's asked again;
- **an approval ends with its scope's file.** When the file changes in any way, goes, stops being valid or expires, the scope's asks and approvals end, so another scope of the same name never uses one;
- a [reload](#reloading-the-configuration) that changes a listener's policy (its `containers`, `pulls`, `approvable`, or `approvals` other than its `webhook`) expires the listener's asks and approvals. A restart forgets them all: they're kept in memory only, and never in the state file.

### What a person sees

**The request's effects, never its command.** An ask says what the request asks beyond the policy, decoded from Docker's own types, and the rest of what it does:

```
{"approval_version": 1, "id": "4zq…", "listener": "sandbox", "scope": "agent-17", "endpoint": "container.create", "state": "pending",
 "asked": "…", "expires": "…", "request_key": "9c1…",
 "effects": {"asks": [{"kind": "capability.add", "value": "NET_ADMIN", "field": "HostConfig.CapAdd[0]", "policy": "capabilities allowed: none"}],
             "context": {"container": "agent-17-tools", "image": "python:3.13", "networks": ["agent-17_default"], "mounts": 1, "memory": 1073741824, "pids": 256, "host_access": false},
             "summary": "Creates the container agent-17-tools of scope agent-17 (image python:3.13), with the capability NET_ADMIN. No host access; 1 mounts of its own; networks agent-17_default."}}
```

`asks` kinds are `capability.add`, `limit.memory`, `limit.pids` and `registry.pull`. An environment, a command, an entrypoint, labels and registry credentials are never shown, not even in part. The format is [`yorvogate-approval.v1.schema.json`](../schemas/yorvogate-approval.v1.schema.json), open for additions.

### Who approves

The users in `admin.approver_uids`, on the admin listener's unix socket. Without it, root alone. Each `/approvals` endpoint checks it, the list included, by the user the kernel names for the connection (in a user namespace, as YorvoGate's own sees it); whoever else may connect gets the [monitoring](#monitoring) only. `check` says who may. A reload changes it.

YorvoGate's image runs as user 65532, which isn't root: without `approver_uids`, `yorvogate approvals` run inside its container (`docker exec`) is refused. Either run the command on the host as root, against the socket in its mounted folder, or list 65532. With 65532 listed, anyone who can exec into that container can approve.

Asks are listed and answered on that socket, never on a listener a scope reaches, so an agent can't approve its own requests: a scope's container can't mount a host path, the admin socket's included. `check` refuses `approvable` on a listener when the admin listener isn't on a unix socket (a TCP one, even on loopback, any local process could reach).

```
yorvogate approvals list                        # the asks waiting, and those approved and not yet used
yorvogate approvals show 4zq…                   # one, with its effects
yorvogate approvals approve 4zq… --by "Ana"     # or deny
```

### The webhook

Optional. With `approvals.webhook`, each new ask is posted to its `url` as it's made, so a person needn't watch `approvals list`. The post only tells: the answer to it is ignored, and an ask is answered on the admin socket alone. A post that fails, or never comes, changes nothing but who hears of the ask: its request is refused when its hold ends, as without a webhook.

```
POST /yorvogate HTTP/1.1
Content-Type: application/json
User-Agent: yorvogate/<version>
X-YorvoGate-Signature: sha256=5d0e…

{"webhook_version": 1, "event": "asked", "sent": "2026-12-04T10:10:00.123456Z", "approval": {"approval_version": 1, "id": "4zq…", …}}
```

- `approval` is the ask as the admin socket shows it, so it never holds an environment, a command, an entrypoint, labels or registry credentials. The format is [`yorvogate-webhook.v1.schema.json`](../schemas/yorvogate-webhook.v1.schema.json), open for additions: ignore fields and `event`s you don't know.
- **Signed.** `X-YorvoGate-Signature` is `sha256=` and the hex HMAC-SHA256 of the body's bytes under the key in `secret_file`: the file's content without trailing white space, at least 32 bytes (`openssl rand -hex 32 > webhook.key`). Check it on the bytes received, before parsing them, and compare in constant time. `sent` is inside what's signed: refuse a post sent more than a few minutes ago, and one whose `approval.id` you've had already, so a post recorded on the way can't be shown again. The key is read at each post, so it can be changed without a reload; `check`, a start and a reload refuse a configuration whose key can't be read.
- **Where:** `url` is `https`, or `http` to a loopback address (`127.0.0.1`, `[::1]`) for a relay on the host. Never a user or password in it (it's logged): the key is how a receiver knows the post is YorvoGate's. Proxies from the environment aren't used.
- **Bounded:** one try, 5 seconds for the whole post, its answer included; a redirect isn't followed (it's a failure); at most 8 posts at once, every listener's together, and 2 of one scope's: an ask beyond them isn't posted (`busy`); at most 4 KiB of the answer is read.
- A webhook is no part of the policy: changing it in a reload keeps the listener's asks and approvals.

### Names that can't be shown

A request isn't asked, and its refusal stands, when a name in it (the container's, the image's, a network's, the registry's or the platform's) holds anything but printable ASCII without a space, is longer than 512 bytes, or has a login in it, or when what it does takes more than 1 KiB to say. `show` prints what's asked before the sentence with those names.

With `--json`, the command prints what the socket answers. The socket's endpoints are `GET /approvals`, `GET /approvals/<id>` and `POST /approvals/<id>` with `{"decision": "approve" or "deny", "by": "<who>"}`. The user who answered, as the kernel names the socket's peer (`peer_uid`), is who decided. `by` (at most 128 characters) is a note beside it, never checked.

### What is logged

Each ask's events are `approval` lines, with `event` (`asked`, `shown`, `approved`, `denied`, `used`, `expired`, `too-many`, and with a webhook `webhook-sent` or `webhook-failed`), `listener`, `scope`, `endpoint`, `approval_id` and `approval_key`; `summary` when it's asked; `peer_uid` when it's shown for the first time, and with `approver_note` (the answer's `by`) when it's answered; `why` when a reload's policy change expired it (`policy-changed`), or its scope's file did by changing, going or expiring (`scope-changed`), or a post failed (`timeout`, `unreachable`, `status` with the receiver's `status`, `busy`, `secret`, `too-large`). The time between `shown` and `approved` or `denied` is how long a person took to decide. A request run on an approval is logged `allowed` with its `approval_key`, and an asked one `refused` with its `approval_id`. `yorvogate_approvals_total` and `yorvogate_approvals_pending` count them.

### What asking doesn't protect against

- **A person who approves something harmful.** `approvable` bounds what they can approve: choose it as the most you'd ever allow.
- **An account in `approver_uids`.** It may approve anything approvable.
- **A webhook receiver that shows something else than it was sent.** A post is signed, but what a chat tool displays isn't YorvoGate's. The admin socket's `show` is.
- **What an approved image does once it runs.** An ask names the image; it doesn't inspect it.

## Docker's defaults

What a scope's container leaves unset, Docker fills in from its own configuration. So YorvoGate doesn't leave it to Docker:

- **It writes the safe value into what it forwards.** A scope's container that doesn't say otherwise gets a private cgroup namespace (`CgroupnsMode: private`, whatever `default-cgroupns-mode` is), Docker's built-in seccomp profile (`seccomp=builtin`, whatever `seccomp-profile` is), and the default runtime YorvoGate last read and found safe. The IPC mode is left as asked: Docker's default is a private or shareable namespace, never the host's, and Compose's `ipc: service:x` needs the shareable one. A trusted listener's requests go to Docker as they came.
- **It reads Docker's defaults** (`/info`) before it answers a scope, then every 60 seconds, and every 10 seconds while they're unsafe or couldn't be read. While they'd widen what a scope may do, every request on a scoped listener is refused (503), saying why:
  - the kernel has no seccomp (Docker lists none), so even the built-in profile can't apply, or Docker's own profile is `unconfined`: Docker reads a container's profile each time it starts, so a container created before YorvoGate wrote `seccomp=builtin` would start unconfined;
  - Docker has neither AppArmor nor SELinux. Set `daemon: {without_lsm: true}` to accept that: Docker Desktop, rootless Docker, and a host without either need it, while Ubuntu has AppArmor;
  - Docker's default runtime isn't `runc` and isn't in every scoped listener's `containers.runtimes`.
- **It notes what changes nothing it checked**, in its log and in `yorvogate check --docker`: Docker's own seccomp profile from a file (scopes' containers get the built-in one anyway), an AppArmor profile from a file, userns-remap, rootless Docker, `no-new-privileges` for every container, and a default cgroup namespace that's the host's (scopes' containers get a private one anyway).

YorvoGate's conformance suite runs in CI against Docker's defaults and against a hardened daemon (CIS: `no-new-privileges`, `icc` off, `userland-proxy` off, `live-restore`, AppArmor and Docker's default seccomp profile).

`yorvogate check --docker` reads Docker's defaults through `upstream`, prints what it found, and fails on what would make scoped listeners refuse. Without `--docker`, `check` doesn't connect to Docker.

| Key | Default | Meaning |
|---|---|---|
| `daemon.without_lsm` | `false` | Accept a Docker with neither AppArmor nor SELinux |

## Reloading the configuration

`SIGHUP` reads the configuration file again, then rescans the scope folders (as it always did). A file the same as the one in effect (by its SHA-256) is left at that: nothing is logged or counted, so a `SIGHUP` sent only to rescan the scopes stays quiet. Another file is checked as `yorvogate check` does without `--docker`: its format, every listener, the TLS files, the scope folders and the spool's folder. Then:

- **It's valid:** it's in effect for the next request of every listener, and logged as `configuration reloaded`, with its `sha256` and the listeners `added`, `removed`, `moved` and `changed`. A request being answered finishes under the configuration it began with; none is decided by half of each.
- **It isn't, or it changes what only a restart can** (below): it's refused and logged as `configuration not reloaded` with the reason, and the running configuration stays. The scope folders are still rescanned.
- **A listener it adds or moves can't be opened** (its address is taken, its folder isn't there): it's refused the same way, every running listener still open. Each new address is opened before anything changes. A listener moved on its own address (its `tls`, `plaintext` or `socket_group` changed) can only be opened again once it's closed; if that fails, the reload is undone, the listener open again as it was. If even that fails, it's logged, and `/readyz` fails its `listeners` check until a reload opens it.

`/readyz`'s `config_sha256` and the `yorvogate_config_info` metric say which file is in effect, and `yorvogate_config_last_reload_success` whether the last reload was taken: an orchestrator that edited the file can check it took. `SIGHUP`s that arrive during a reload make one more after it.

What a reload changes:

- **Policies and limits**, on every listener: `allow`, `containers`, `pulls`, `builder_apparmor_profiles`, `allow_privileged_builders`, `expiry_removal`, `clients`; and `api`, `body_limit`, `load_limit`, `daemon`, `spool`'s `limit`, `loads`, `ratio` and `unpacked`, `admin.scope_labels`, `shutdown_grace`, and a scoped listener's `limits`. A stream already open (attach, exec) goes on: it was allowed under the policy it began with. To end streams, restart YorvoGate, or revoke the credential they came with.
- **Credentials:** a trusted listener's `clients` pin removed, or a certificate whose CA is no longer in `client_ca`, ends the requests and streams that came with it (`by: revoked`), as a scope file's change does.
- **Trusted listeners**, added and removed. A trusted listener whose `address`, `socket_group`, `tls` or `plaintext` changes is moved: it's closed, its connections and streams with it (`by: reload`), and opened again. One renamed is one removed and one added.
- **Spool limits lowered** below what loads in flight hold: those loads finish, and new ones wait for their turn, or are told to retry, until what's held is under the new limits.

What needs a restart (a reload that changes it is refused): `upstream`, `state_file`, `spool.dir`, `limits.connections` (the top level's), the `admin` listener (added, removed, its `address` or `socket_group`); and every scoped listener's layout: adding or removing one, and its `name`, `mode`, `address`, `scope_sockets`, `scopes`, `socket_group`, `tls` and `require_peer_uids`. Scoped listeners' claims are decided together, by listener, so they stay as they started.

## Stopping

On `SIGTERM` or `SIGINT`, YorvoGate stops accepting at once: every listener closes, and a unix socket's file goes, so a client fails at once rather than waiting. `/readyz` answers 503 with `"draining": true`, and the admin listener answers until the end. Requests being answered and open streams then have `shutdown_grace` (8 seconds by default) to end on their own. When it's over, what's still open is closed: each stream is logged as `stream closed` with `by: shutdown`, and an image load being checked is cancelled, its spooled file removed. Then YorvoGate exits 0. Meanwhile the scope files are still read: a scope removed or expired has its streams ended at once, not at the end of the grace. No socket is opened, and no removal at expiry starts. A second `SIGTERM` or `SIGINT` ends the wait at once.

Docker and Compose give a container 10 seconds to stop before they kill it. Keep `shutdown_grace` under the container's stop timeout (Compose's `stop_grace_period`), or raise that with it: a process killed mid-drain logs nothing of the streams it had.

## Reason codes

Every refusal of a Docker request says why twice: in Docker's `message`, for people, which may change between releases, and in `code`, for programs, which doesn't. Docker's clients show the message and ignore the rest (see [what a refusal says](#what-a-refusal-says) for the whole answer):

```
{"message": "yorvogate: container.create jane-php-1: adding the capability SYS_ADMIN isn't allowed (allowed: NET_BIND_SERVICE, CHOWN)", "code": "policy.capability", "refusal_version": 1, "problems": […]}
```

A refusal that collects several problems (a container's, network's or volume's configuration, an update, a network connect) has the first one's code, and the log line lists every problem's code (`codes`, the first 32, with `codes_total`). An authentication failure always has `auth.rejected`, whatever its cause, so a client learns nothing of which scopes exist; the log says the cause (`auth_failure`, below). The codes, and what each means:

| Code | Meaning |
|---|---|
| `approval.denied` | A person denied the request (the approval's id): the same request is denied until the ask expires. |
| `approval.pending` | The request needs a person's approval (it keeps within what the listener's approvable allows): it's asked, by the approval's id. Once it's approved, send the same request again; it runs once. |
| `approval.too-many` | The scope has as many asks waiting as the listener allows (approvals.pending), or the gate as many as it keeps: retry when one is answered (Retry-After). |
| `auth.rejected` | No such scope, or not its credentials (token, certificate, socket or peer user). Every authentication failure has this code; its cause is only logged. |
| `body.field-not-allowed` | A field of the body is set that a scope may not set. |
| `body.invalid` | The body isn't one value of what Docker reads there. |
| `body.missing` | The endpoint takes a body, and none came. |
| `body.stalled` | A body forwarded as it comes (an archive put into a container) stopped arriving. |
| `body.too-large` | The body is larger than body_limit, or over 4 MiB where it creates a container, a network or a volume. |
| `body.unexpected` | The endpoint takes no body, and one came. |
| `body.unreadable` | The body couldn't be read (it stopped, or came too slowly). |
| `daemon.answer-too-large` | Docker's answer is larger than YorvoGate passes on (a container, network or volume of a list over 32 MiB, an image it has to check over 1 MiB, another answer over 16 MiB). When a list's answer has already started, its connection is cut instead. |
| `daemon.defaults-unread` | Docker's defaults haven't been read yet: scoped requests wait for them. |
| `daemon.defaults-unsafe` | Docker's defaults would widen what scopes may do (or couldn't be read). |
| `daemon.unavailable` | Something of Docker's own that a check needs couldn't be read (its platform). |
| `daemon.unreachable` | Docker didn't answer a request YorvoGate forwarded. |
| `daemon.version-not-served` | The request's API version is one YorvoGate serves, but Docker on this host doesn't (newer or older than its range). |
| `gate.undecided` | YorvoGate couldn't decide on the request (an error of its own, or Docker's while it looked something up). |
| `header.content-type` | The Content-Type isn't one value, or isn't valid. |
| `header.form-body` | A form body, whose parameters Docker would read over the checked query. |
| `header.too-long` | A header is longer than YorvoGate forwards. |
| `header.twice` | A header YorvoGate reads or forwards is given more than once. |
| `listener.not-allowed` | The endpoint isn't one of the trusted listener's groups. |
| `load.busy` | Too many image loads at once: retry (Retry-After). |
| `load.entries` | The archive has more entries than an image archive may. |
| `load.invalid` | The archive isn't an image archive YorvoGate reads, or holds names or blobs it may not. |
| `load.spool-full` | The image spool is full now: retry (Retry-After). |
| `load.stalled` | The archive stopped arriving, or arrives too slowly. |
| `load.too-large` | The image archive is larger than load_limit, or than the spool (spool.limit). |
| `load.unpacked` | The archive decompresses to more than its bound (spool.ratio, spool.unpacked), or took too long to check. |
| `load.unreadable` | The archive couldn't be read. |
| `policy.builder` | A builder that isn't configured as a builder must be, or a use of it beyond buildctl dial-stdio. |
| `policy.capability` | A capability beyond the listener's, or not dropping all where it must. |
| `policy.egress` | A network that isn't internal, for a scope without egress. |
| `policy.exec` | An exec that isn't allowed (privileged). |
| `policy.host-access` | It would reach the host: privileged, a host path, devices, published ports. |
| `policy.image` | An image reference that isn't valid, or missing. |
| `policy.limit` | A resource limit missing, above the listener's, or one that's unlimited. |
| `policy.logging` | A log driver or log option that isn't allowed. |
| `policy.mount` | A mount or volume that isn't allowed (its type, source, driver, options or subpath). |
| `policy.namespace` | A namespace mode that isn't allowed (the host's, or one Docker would read as the host's). |
| `policy.network` | A network, alias, address, driver or subnet that isn't allowed. |
| `policy.platform` | A platform that isn't the host's, nor one the listener allows. |
| `policy.registry` | A registry the listener's scopes may not pull from. |
| `policy.runtime` | A runtime or isolation that isn't allowed. |
| `policy.security` | A security option, or no-new-privileges, that isn't the listener's. |
| `query.invalid` | A query parameter's value isn't valid (filters that aren't JSON lists, or one YorvoGate doesn't list). |
| `query.not-allowed` | A query parameter that isn't allowed, or that YorvoGate doesn't forward, for the endpoint. |
| `query.twice` | A query parameter is given more than once. |
| `route.invalid` | The path isn't canonical, or its API version isn't one YorvoGate serves. |
| `route.unknown-endpoint` | An endpoint YorvoGate doesn't know (a newer Docker's, or none of Docker's). |
| `scope.connection-bound` | The connection is another scope's: a connection is the scope of its first request. The connection is closed. |
| `scope.container-host-access` | It runs code in, reads, writes or joins one of the scope's containers that has what the scope may not have (the host's namespaces, devices or paths, more capabilities). Recreate it through YorvoGate. |
| `scope.endpoint-not-allowed` | The endpoint isn't one a scope may use. |
| `scope.expired` | The scope has expired (its file's expires): every request of it is refused until the file gives a later time, or is removed. |
| `scope.image-not-own` | The image name isn't in the scope's image namespaces. |
| `scope.label-not-own` | The object doesn't carry the scope's owner label, or carries another scope's. |
| `scope.large-entry` | Another of the scope's requests has held over 64 KiB of what Docker answered (a list's entry; a network's or an image's inspection, an image's history) for 30 s, and a scope holds one such piece at once: read that answer to its end, or close it (Retry-After). Or 20 s went by while others of its requests were decided on with objects described in over 64 KiB, one at once: try again. When a list's answer has already started, its connection is cut instead. |
| `scope.name-not-own` | The name isn't under the scope's prefixes. |
| `scope.name-taken` | The name is under the scope's prefixes, but another owner's object has it. |
| `scope.not-found` | The object isn't the scope's: answered as one that doesn't exist. |
| `scope.object-not-own` | What the request joins, mounts or prunes (a container, network or volume) isn't the scope's. |
| `scope.too-many-connections` | The scope has as many connections open as the listener allows (limits.connections): use one of them. The connection is closed. |
| `scope.too-many-requests` | The scope has as many requests in flight as the listener allows (limits.requests): retry when one ends (Retry-After). |
| `stream.upgrade-only` | A stream allowed only as an HTTP upgrade, to the protocol Docker switches to. |

### What a refusal says

Besides `message` and `code`, a refusal lists its problems, so a program (an agent, an SDK, an orchestrator) can fix the request without parsing the message. The answer is `yorvogate-refusal.v1.schema.json` ([formats and versions](#formats-and-versions)):

```json
{
  "message": "yorvogate: container.create jane-web: adding the capability SYS_ADMIN isn't allowed (allowed: CHOWN, NET_BIND_SERVICE); HostConfig.Sysctls isn't allowed",
  "code": "policy.capability",
  "refusal_version": 1,
  "problems": [
    {"code": "policy.capability", "in": "body", "field": "HostConfig.CapAdd[0]",
     "allowed": {"kind": "one-of", "values": ["CHOWN", "NET_BIND_SERVICE"]},
     "message": "adding the capability SYS_ADMIN isn't allowed (allowed: CHOWN, NET_BIND_SERVICE)"},
    {"code": "body.field-not-allowed", "in": "body", "field": "HostConfig.Sysctls",
     "allowed": {"kind": "unset"}, "message": "HostConfig.Sysctls isn't allowed"}
  ]
}
```

Each problem has:
- `code`, and `message`, for people.
- `in`: the part of the request it's in, `body`, `query`, `header` or `path` (a closed list). Absent when the problem isn't about one part (Docker's defaults, a lookup that failed).
- `field`: where in that part. In a body, a path by Docker's JSON names, with list indexes and map keys: `HostConfig.Mounts[2].VolumeOptions.Subpath`, `HostConfig.LogConfig.Config["max-size"]` (a key is a JSON string, escaped as JSON escapes it). In a query, header or path, the parameter's or header's name. Absent for the part as a whole (an image archive).
- `allowed`: what the policy would accept there, when that can be said. Its `kind` is an open list; an unknown kind is read by the problem's message.

  | kind | Means | With |
  |---|---|---|
  | `unset` | Leave it out. | |
  | `required` | It must be set. | `values` (one of them), or `min` and `max` |
  | `one-of` | One of these values. | `values` |
  | `at-most`, `between` | A number in this range. | `max`, `min`, `unit` |
  | `prefixed` | A name starting with one of these. | `values`: the scope's prefixes |
  | `under` | Inside one of these. | `values`: image namespaces, registries, subnets |
  | `own` | One of the scope's own objects (never listed), or of these shared ones. | `values` |
  | `none` | Nothing here is allowed for this scope. | |
- `retry_after`, on a refusal that's only for now (`load.busy`, `load.spool-full`), as its `Retry-After` header says.

A refusal with more than 32 problems answers the first 32, with `"problems_truncated": true`, and its message says how many more there are.

What's allowed is the policy's: the listener's configuration, the scope's own file and YorvoGate's fixed rules. It's never another scope's, nor what Docker holds, nor what's in use now: a load too large for the spool is told `spool.limit`, never what's left of it, since the spool is every scope's. Some refusals never say where or what's allowed:
- `auth.rejected`, whatever the cause;
- `scope.not-found`, which is answered the same for another scope's object as for one that doesn't exist;
- `scope.name-taken`, which never says whose the name is;
- `scope.object-not-own` and `scope.label-not-own`, whose `allowed` is `own`, without listing the scope's objects.

**For agents and SDKs:** read `problems`, change each `field` by its `allowed`, and retry once. An agent working through Compose maps the field to Compose's own (`HostConfig.CapAdd` is `cap_add`). The gate still decides: what `allowed` says only describes the policy, and a request is allowed because it passes the checks, never because it follows a refusal's advice.

## Monitoring

The optional `admin` listener answers an operator's monitoring, never Docker's API. It's a unix socket (`socket_group` as for any listener), or a loopback TCP address only (`tcp://127.0.0.1:9100`, `tcp://[::1]:9100`). Prefer the unix socket: in a container with no network (`network_mode: none`), loopback TCP is reachable only from inside it. The monitoring below holds no secret, names no scope unless `scope_labels` is on, and is GET only. On a unix socket the listener also has [the asks' endpoints](#asking-a-person), for `approver_uids` alone. A connection that sends nothing is closed after 5 seconds, and one that doesn't read its answer after 20.

- **`/healthz`**: `ok` while the process serves. Use it for liveness: to restart YorvoGate, and for what starts after it (Compose's `depends_on` with `condition: service_healthy`).
- **`/readyz`**: 200 when scoped requests can be served now, else 503, with each check and why not ([schema](../schemas/yorvogate-readiness.v1.schema.json)):

  ```
  {"ready": false, "checks": {"docker": "ok", "defaults": "ok", "api_versions": "Docker serves API 1.58 to 1.61, YorvoGate 1.44 to 1.57: no version is both's", "scopes": "ok", "spool": "ok"}}
  ```

  The checks: Docker answers its `_ping` (asked at most once a second, whatever scrapes), its defaults are read and safe, its API versions overlap YorvoGate's, every scopes folder can be read, the spool's folder can be written, every listener of the configuration in effect is open (`listeners`: see [reloading](#reloading-the-configuration)). The answer also has `config_sha256`, the SHA-256 of the configuration file in effect (see [reloading](#reloading-the-configuration)), and `"draining": true` once YorvoGate is [stopping](#stopping), when it's never ready. **`degraded`** says what doesn't work while the rest is served, and leaves YorvoGate ready, since one scope's fault mustn't take the others out of service: `scope_sockets` (valid scopes whose socket couldn't be opened, how many on each listener, and which with `scope_labels`) and `state_file` (it can't be read or written, so what scopes hold is lost at a restart). It's absent when nothing is wrong. Use `/readyz` to route and to alert. **Never restart on it**: a Docker that's down, or whose defaults are unsafe, isn't fixed by restarting YorvoGate.
- **`/metrics`**, in Prometheus's text format:

| Metric | Type | Labels |
|---|---|---|
| `yorvogate_requests_total` | counter | `listener`, `endpoint` (the [endpoint's name](#what-a-scope-may-do), or `unknown`), `outcome` (`allowed`, `refused`) |
| `yorvogate_refusals_total` | counter | `listener`, `code` ([reason codes](#reason-codes)), and `scope` with `scope_labels` |
| `yorvogate_auth_failures_total` | counter | `listener`, `cause` (as the log's `auth_failure`) |
| `yorvogate_docker_errors_total` | counter | `listener`: requests Docker didn't answer, except where the client went first. A Docker that answers nothing shows in `/readyz`, which asks its `_ping`; one that hangs on some requests only doesn't |
| `yorvogate_auth_log_dropped_total` | counter | `auth failed` log lines dropped by their limits (below) |
| `yorvogate_limit_log_dropped_total` | counter | `refused` log lines dropped by their limits (below) |
| `yorvogate_decision_seconds` | histogram | `listener`: how long YorvoGate took to decide |
| `yorvogate_docker_seconds` | histogram | `listener`: how long Docker took to start its answer (streams excluded) |
| `yorvogate_streams_open` | gauge | `listener` |
| `yorvogate_requests_in_flight` | gauge | `listener`, and `scope` with `scope_labels`: scoped requests in flight, streams included ([limits](#limits)) |
| `yorvogate_spool_bytes`, `yorvogate_spool_loads` | gauge | `of` (`used`, `limit`) |
| `yorvogate_scopes` | gauge | `listener`, `state` (`loaded`, `refused`, `reserved`) |
| `yorvogate_scope_sockets_failed` | gauge | `listener`: valid scopes whose socket couldn't be opened at the last scan |
| `yorvogate_state_file_ok` | gauge | — : 1 when the state file could be read and written at the last scan, or there's none |
| `yorvogate_docker_up`, `yorvogate_docker_defaults_safe` | gauge | — |
| `yorvogate_build_info` | gauge | `version`, `api_min`, `api_max` |
| `yorvogate_config_reloads_total` | counter | `result` (`reloaded`, `refused`) |
| `yorvogate_config_last_reload_success` | gauge | — (1 before any reload) |
| `yorvogate_approvals_total` | counter | `listener`, `event` (`asked`, `shown`, `approved`, `denied`, `used`, `expired`, `too-many`, `webhook-sent`, `webhook-failed`): [asks for a person's approval](#asking-a-person) |
| `yorvogate_expiry_removals_total` | counter | `kind` (`container`, `network`, `volume`), `result` (`removed`, `failed`): [removal at expiry](#removal-at-expiry) |
| `yorvogate_approvals_pending` | gauge | — : asks waiting for an answer, every listener's |
| `yorvogate_config_info` | gauge | `sha256`: the configuration file in effect |
| `go_goroutines`, `go_memstats_heap_alloc_bytes`, `go_memstats_sys_bytes`, `go_gc_heap_goal_bytes`, `go_gc_gomemlimit_bytes` | gauge | — : Go's runtime, as Prometheus's Go client names them (the heap's live objects, what the runtime has from the system, the next collection's goal, `GOMEMLIMIT`) |

Every label's values are bounded, so the series don't grow with traffic. Without `scope_labels`, they don't grow with scopes either. With it, refusals are counted per scope and code, which is what to look at per site. To scrape the unix socket, give Prometheus the socket (or a sidecar such as socat), or use loopback TCP on the host.

**Alerts worth having:**

| Alert on | It means |
|---|---|
| `/readyz` failing for minutes | Scoped requests aren't served |
| `yorvogate_docker_up == 0` | Docker doesn't answer |
| `yorvogate_docker_defaults_safe == 0` | Docker's defaults are unsafe or couldn't be read, and scoped requests are refused |
| `yorvogate_scope_sockets_failed > 0` | A scope's client can't connect |
| `yorvogate_state_file_ok == 0` | What scopes hold would be lost at a restart |
| A rise of `yorvogate_refusals_total` for a code | A client changed, or is probing |

**When Docker doesn't answer** (it's restarting), YorvoGate treats Docker's defaults as unread from that request on. Scoped requests are refused (503, `daemon.defaults-unread`) until it has read them again, which it tries about every second. So no request is forwarded under the defaults of the Docker before a restart, even one shorter than the 60-second read.

**Log lines are limited, the metrics aren't.** So alert on `yorvogate_refusals_total` and `yorvogate_auth_failures_total`, which count everything, not on lines:

| Lines | At most, each minute |
|---|---|
| `auth failed` | 10 from one source (an IPv6 source counts by its /64), and 600 in all |
| `refused`, a scope's | 10 for each reason code and 60 in all, and 600 for all scopes together |
| `refused`, no scope's | The same limits by listener and source, and 600 together of their own. So clients that don't authenticate can't use up the scopes' lines |
| `refused` with `scope.too-many-requests` or `scope.too-many-connections` | 10 more for each of the two, from 600 of their own |

What's dropped is counted (`yorvogate_auth_log_dropped_total`, `yorvogate_limit_log_dropped_total`) and said once a minute: one `auth failed lines dropped` line, and a `refused lines dropped` line for each scope (or `listener` and `source`) with how many were `dropped`. The 20 with the most have a line each, and the others share one.

## Logs

YorvoGate writes one line of JSON per decision, on standard error. Under a flood, [some refusals have no line](#monitoring), and the metrics count them all.

```
{"time":"…","level":"WARN","msg":"refused","log_version":1,"request_id":"5ffb2dfacc1b6c5b769473a8fffb9d0a","source":"uid=1000","method":"POST","path":"/v1.56/containers/create","listener":"sites","scope":"jane","status":403,"code":"policy.capability","reason":"container.create jane-php-1: adding the capability SYS_ADMIN isn't allowed (allowed: NET_BIND_SERVICE, CHOWN)","decision_ms":1.9}
```

The format is published ([schema](../schemas/yorvogate-log.v1.schema.json), `"log_version": 1` in each line) and open for additions, so ignore fields you don't know. A field removed, or one whose meaning changes, is a new `log_version`. **Match on `code`, never on `reason`,** which is free text for people.

**To see only refusals,** filter by `msg`, not by level: other warnings are WARN lines too.

```sh
sudo docker compose logs --no-log-prefix yorvogate | jq -c 'select(.msg == "refused" or .msg == "auth failed")'
journalctl -u yorvogate -o cat | jq -c 'select(.msg == "refused" or .msg == "auth failed")'
```

**What a line is about** (`msg`):

| `msg` | When |
|---|---|
| `allowed`, `refused` | A decision |
| `not forwarded` | After an `allowed` with the same `request_id`: the scope expired before the request was sent. With `code` and `reason` |
| `Docker's answer not passed on` | After an `allowed` with the same `request_id`: YorvoGate refused Docker's answer. With `code` and `reason` |
| `auth failed` | Why an authentication failed (below) |
| `stream opened`, `stream closed` | A stream (below) |
| `approval` | An ask's events ([asking a person](#asking-a-person)) |
| `configuration reloaded`, `configuration not reloaded` | A [reload](#reloading-the-configuration) |
| `stopping`, `stopped` | A [stop](#stopping) |
| `scope expired`, `removed`, `not removed`, `scope removal`, `scope removed`, `scope removal stopped` | An [expiry](#expiring-a-scope) and a [removal](#removal-at-expiry) |
| `images left out` | A warning: a list of images, or an `/info`, left out images [too large to list](#an-image-too-large-to-list). `images_left_out` is how many, and `entry_limit` the bound in bytes |

**A decision's fields:**

| Field | Meaning |
|---|---|
| `request_id` | The request's ID, also in its answer's `X-Request-Id` header. It's always the gate's own, so one client can't make its lines look like another's |
| `client_request_id` | The client's own `X-Request-Id` (1 to 64 of `A-Z a-z 0-9 . _ -`), so an orchestrator can find its operations |
| `source` | Over TCP, the peer's IP address and port. On a unix socket, `uid=<n>`, the connecting user as the kernel reports it |
| `listener`, `method`, `path`, `endpoint` | The request. `path` is cut to 256 bytes |
| `scope` | The authenticated scope |
| `decision_ms` | How long YorvoGate took to decide, a refusal's hold included. Docker's own time isn't in it |
| `status`, `code`, `reason` | For a refusal ([reason codes](#reason-codes)) |
| `codes`, `codes_total` | For a refusal with several problems: the first 32 codes, and how many there are |
| `headers_not_forwarded`, `headers_not_forwarded_more` | The names of the first 20 headers that weren't forwarded, and how many others |
| `other_owners_objects`, `other_owners_total` | For a prune that another scope's objects were kept out of, or that was refused for them: the names of the first 10, and how many ([why](#an-object-two-scopes-labels-mark)) |

**Failed authentications.** The client is told nothing but `auth.rejected`, and its connection is closed (`Connection: close`). The cause is only here, in `auth_failure`, with `claimed_scope` (cut to 64) and `source`. It's one of `no-credentials`, `unknown-scope`, `scope-file-invalid`, `wrong-token`, `token-expired`, `peer-not-allowed`, `names-another`, `certificate-not-pinned`, `certificate-expired` and `token-on-certificate-listener`. The line is written after the client has its answer, so the answer's timing doesn't depend on the cause. A token is never logged, in any line.

**Streams** are requests upgraded to a connection of their own: attach, exec, a builder's dial-stdio. `stream closed` has `duration_ms`, `bytes_in`, `bytes_out` and `by`:

| `by` | Who ended it |
|---|---|
| `ended` | The client or Docker. The two can't be told apart |
| `revoked` | Its scope or credential no longer allows it |
| `shutdown` | YorvoGate [stopped](#stopping) |
| `reload` | A reload removed or moved its listener |

Followed logs are an ordinary answer, logged as `allowed`.

**A line can't be forged.** A character that isn't seen, or that changes how others are (a control, a line break, a bidirectional override, a zero-width character, a filler, a variation selector, a space other than an ordinary one), is written as its code (`\u202e`). So a line can't be split, read as JSON or as text. A value is cut at about 1 KiB, and a list at 8 KiB, with `…`. Letters of every script stay as they are, also those that look like another or are written from right to left. Refusals are made safe the same way, each `field` too, which is cut at 512 bytes.

## Formats and versions

The configuration and the scope files each say their format: `version: 1` (YAML) and `"version": 1` (JSON). YorvoGate refuses a version it doesn't read, so a file written for a newer format fails at once, saying so, instead of being half-understood. Each format has a JSON Schema, published with every release (`yorvogate-config.v1.schema.json`, `yorvogate-scope.v1.schema.json`; and for what YorvoGate gives, `yorvogate-scope-status.v1.schema.json` for the [scope status](#scope-status) answer, `yorvogate-refusal.v1.schema.json` for [a refusal](#what-a-refusal-says), `yorvogate-log.v1.schema.json` for [the log](#logs), `yorvogate-readiness.v1.schema.json` for [`/readyz`](#monitoring), `yorvogate-version.v1.schema.json` for `yorvogate version --json`, the Docker API versions a build serves, and `yorvogate-approval.v1.schema.json` for [an ask](#asking-a-person) on the admin socket, `yorvogate-webhook.v1.schema.json` for a webhook's post of one) and kept in [`schemas/`](../schemas): an orchestrator can check what it writes before YorvoGate reads it.

- From 1.0, every 1.x reads 1.0's formats with the same meaning, and what YorvoGate gives only grows ([compatibility](compatibility.md)). A field deprecated in a 1.x keeps working until 2.0, named by `yorvogate check` and in the log of each load.
- Before 1.0, a change that broke a format shipped only in a minor release (0.4, 0.5), never in a patch release (0.3.1), and an old format kept working for at least one minor release after its successor, with a warning.
- A configuration without `version` was read as version 1 in 0.3, with that warning, and is refused from 0.4. A scope file without one was read as version 1, with the warning, until 0.4, and is refused from 0.5.
- Each format's version moves on its own: a new configuration format doesn't change the scope files', or the reverse.
- What YorvoGate reads (the configuration, scope files) is closed: a field it doesn't know is refused. What it gives (scope status, refusals, the log) is open for additions at every level: a release may add optional fields within a version, and values to an open list. A client should ignore fields it doesn't know, and treat an unknown value of an open list as the list's general case.
- Each list of values says whether it's open or closed (`x-list` in the schemas). Open lists are reason codes, a refusal's `allowed` `kind`, the log's `msg`, `auth_failure` and `by`, and `taken`'s `kind`. A refusal problem's `in` is closed. A closed list is a scope's `state`: a new state is a new version, since orchestrators wait on knowing every one.
- A new version comes with a field removed or renamed, a field made required or given another type, a change of meaning, a value added to a closed list, or a cause moved to another value of an open list (a refusal keeps its code once it has one).

## Migrating from 0.1.0

Run `yorvogate check` with the new version on your configuration and scope folders before you switch: it names every file 0.2 refuses, and why.

- **`containers` in a scope file is refused.** Name the scope's BuildKit builders in `builders`, exactly (no `*`). A builder is no longer a container the scope may use: it may only be inspected and reached with `buildctl dial-stdio`, and only while it's configured as [builders](#builders) says. In practice:
  - create each builder yourself, with BuildKit's rootless image (buildx's `docker-container` driver always makes privileged ones), and register it with buildx's `remote` driver;
  - on Ubuntu 23.10 and later, load the [AppArmor profile](#builders) (a release file, and in `examples/apparmor`) and list it in the listener's `builder_apparmor_profiles`;
  - builds go through a [scope socket](#scope-sockets), since buildx sends no header tokens on its own connections.
- **Scopes may not share an owner label, a prefix, an image namespace or a builder.** The scope file that came later is refused. Names that nest (`jane`, `jane-blog`) are fine: a name belongs to the longest prefix it starts with.
- **What a scope creates may not carry another scope's owner label**, and a volume a container's mount creates gets the scope's own.
- **A scope's request may not have a form body** (`application/x-www-form-urlencoded`, `multipart/*`), and `image.create` (a pull) may not have a body at all. The Docker CLI and Compose send neither.
- **Image answers** (list, inspect, history) name an image only by the tags and digests the scope may see.
- New, optional: [`scope_sockets`](#scope-sockets) (a socket per scope, where `token_sha256` becomes optional) and `socket_group` on any listener with unix sockets.
