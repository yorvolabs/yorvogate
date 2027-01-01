# Configuration

One YAML file (`--config`, by default `/etc/yorvogate/yorvogate.yaml`). It's read strictly: an unknown key, a second document or an invalid value stops YorvoGate with the reason, never a default in its place. `yorvogate check --config …` reads it and every scope file without starting; with `--docker`, it also reads [Docker's defaults](#dockers-defaults).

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

Every answer tells the client the newest API version both Docker and YorvoGate serve: a newer Docker's own (in the `Api-Version` header and in `/version`) is given as `max`, and Docker's minimum as `min` when it's older. A Docker older than `min` keeps its own version: no version is served by both, and YorvoGate refuses its clients' requests, saying so. A client that negotiates its version, as the Docker CLI, Compose and buildx do, then asks for one YorvoGate serves, so upgrading Docker before YorvoGate doesn't lock clients out. A scope's request for a version YorvoGate serves but Docker doesn't (newer than Docker's newest, or older than its oldest, as a client that pins its version may send) is refused with `daemon.version-not-served` before anything is checked, naming the versions both serve. Until Docker's versions have been read, Docker answers instead, and when Docker doesn't give its oldest, it answers any version up to its newest. A trusted listener leaves the version to Docker.

## Scope sockets

A scoped listener can give each scope a unix socket of its own instead of one address: `scope_sockets: <folder>` in place of `address`. For each valid scope file, YorvoGate makes `<folder>/<scope>.sock`; a request on it is that scope's, with no header and no token. This is how builds are scoped: buildx doesn't send `config.json`'s `HttpHeaders` on its own connections, but it connects to whatever socket its Docker context names.

No other socket may be in a `scope_sockets` folder, or in a folder under it: a scope of its name would have its place. A listener's `address` or `admin.address` there is refused, symbolic links followed.

A socket's file that's removed or replaced is made again at the next read, and the connections it had go on. This holds for every unix socket YorvoGate opens: one that another running process still serves is left alone, and is an error (stop the old YorvoGate before the new one starts); one nobody serves is replaced; one of another user's, whose state YorvoGate can't tell, is an error too (if no YorvoGate is running, remove the file); and a YorvoGate that stops removes its own file only, never its successor's.

- A socket comes with its scope file and goes with it. The folders of scope files are read again every 2 seconds, and at once on `SIGHUP`. A scope removed, no longer valid, or expired has its socket closed, with every connection on it, streams (attach, exec) included.
- A request on a scope's socket that names a scope (`X-YorvoGate-Scope`) must name that one: one that names another is refused, never acted on as the other.
- `token_sha256` is optional in the scope files of such a listener. A scope file with one may serve a token listener too.
- YorvoGate makes the sockets, so its user needs write access to the folder. Sockets are mode `0660`, owned by YorvoGate's user and `socket_group`. With no `socket_group`, a socket's group is the one a new file in its folder gets: YorvoGate's own, or the folder's where the folder is set-group-ID. That holds for every unix socket, the admin listener's too. They're made so that no one else can connect before the mode and group are set. A file at a socket's path that isn't a socket is left alone, and the scope's socket isn't made (it's logged, and tried again at the next scan).

**Whoever can open a scope's socket is that scope.** The folder belongs where only the orchestrator, or the one client each socket is given to, can reach it: a volume only the orchestrator mounts, then each scope's socket alone mounted into that scope's client. Never give a client the folder.

## TLS and client certificates

A TCP listener takes `tls`: its `certificate` and `key` (PEM files), and with `client_ca`, the CAs its clients' certificates must come from (mTLS; an empty `client_ca` is refused). YorvoGate speaks TLS 1.3 only. It reads the files again every 2 seconds and on `SIGHUP`, so a renewed certificate needs no restart. Files that don't load keep the last good ones in use, logged at error level, and a client CA that doesn't load never leaves a listener without client verification. `yorvogate check` warns when a certificate expires within 14 days.

**Off loopback, a TCP listener needs mTLS** (`tls` with `client_ca`), whatever its mode. Otherwise the configuration is refused, unless the listener says `plaintext: i-understand`. A trusted listener has no other authentication, and a token sent with every request can be read and replayed by whatever sees the connection. Loopback addresses (`127.0.0.1`, `[::1]`) need neither. A host name never counts as loopback, `localhost` included: names aren't resolved.

**On a scoped listener with `client_ca`, the certificate is the scope:**

- Its subject's common name is the scope's name. It has exactly one common name, and it's exactly a scope file's name.
- Its extended key usage includes client authentication (`clientAuth`). A server's certificate from the same CA is refused.
- **Any certificate the CA issues with the name `jane` is `jane`.** Keep a CA for each listener's clients, and pin each scope's keys in its scope file (`certificates`), so one can be revoked without changing the CA. `yorvogate check` warns about scopes that pin none.
- A certificate is the only credential: no token is needed, and a request that sends `X-YorvoGate-Token` is refused. A request may name its scope (`X-YorvoGate-Scope`), but only its own.
- A certificate is checked on every request, not only when its connection is made: one that expired, whose CA was removed from `client_ca`, or that its scope no longer pins is refused on a connection kept alive too. Its requests being answered, streams included, end at the next scan. A scope removed or no longer valid ends them the same way.
- buildx's own connections carry the certificate too, unlike a token, which buildx doesn't send: through a Docker context with the scope's certificate, its `remote` driver reaches the scope's builder as that scope. Make that context the current one too, since `--load` sends the result to the current endpoint: the conformance suite builds an image that way, on rootless BuildKit, and loads it through the scope.

**On a trusted listener with `client_ca`,** a certificate a CA in the file issued directly may connect: not one under an intermediate, whichever intermediates the client sends. An orchestrator whose certificate comes from an intermediate lists that intermediate in `client_ca`. `clients: [{sha256: …}]` limits it to those public keys (an empty list is refused). Like a scope's, a trusted client's certificate is checked on every request, and its requests and streams end when it expires or its CA is removed. Removing a pin takes effect at the next [reload](#reloading-the-configuration), which ends that certificate's requests and streams and no others. A reload whose `clients` is empty is refused, so the pins before it stay in effect until the file is right: to let no one in, remove the listener.

**Give each trust level its own root.** A trusted listener's CA can't be a scoped listener's (by public key), nor sit above or below one: a CA in one listener's `client_ca` that chains up to one in the other's is refused, at start and at each read of the files, as the files that don't load are. Clients send their own intermediates, so under a shared root a scope's certificate would open the trusted listener. Two CAs related only through an intermediate in neither file can't be seen: the trusted listener's direct-issuance rule is what refuses those.

A CA, a scope's certificate, and its pin, with OpenSSL:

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

The last line is the pin: `"certificates": [{"sha256": "<it>"}]` in `jane.json`. The client uses a Docker context with its certificate, key and the CA of YorvoGate's own certificate, verifying the gate:

```sh
docker context create gate --docker "host=tcp://gate.example:2376,ca=/path/to/gate-ca.pem,cert=jane/cert.pem,key=jane/key.pem"
```

Or `DOCKER_HOST=tcp://gate.example:2376 DOCKER_TLS_VERIFY=1 DOCKER_CERT_PATH=<a folder with ca.pem, cert.pem and key.pem>`. Always verify (`--tlsverify`, `DOCKER_TLS_VERIFY=1`): a client that doesn't would talk to whoever answers.

To rotate a certificate, pin the new key alongside the old one, give the client the new certificate, then remove the old pin.

## Containers (scoped listeners)

What a scope's containers may ask of the host. Whatever isn't listed is refused, and some things never are allowed: privileged containers, the host's namespaces (`host` PID, IPC, UTS, user, cgroup and network modes), host paths (bind mounts, volumes bound to the host), devices and GPUs, kernel parameters, published ports, links, another cgroup parent, runtime annotations, storage options, Docker's default bridge, unmasked or writable `/proc` paths, real-time scheduling, a disabled OOM killer.

| Key | Default | Meaning |
|---|---|---|
| `capabilities` | none | Capabilities that may be added, by name without `CAP_` (`ALL` never) |
| `drop_all_capabilities` | `false` | Every container drops all capabilities first (`CapDrop: [ALL]`) |
| `no_new_privileges` | `false` | Every container runs with `no-new-privileges` |
| `security_options` | none | Other security options allowed, exactly as written (`no-new-privileges` always is). Listing `no-new-privileges=false` lets the listener's containers take back what a hardened daemon's `no-new-privileges` default gives them |
| `runtimes` | none | Runtimes allowed besides Docker's default |
| `log_drivers` | none | Log drivers allowed besides `json-file`, `local` and `none` |
| `log_options` | none | Options of the listed log drivers, each with the exact values allowed (`syslog-address: [udp://10.0.0.9:514]`); see [log options](#log-options) |
| `max_log_buffer` | 4 MiB | The largest `max-buffer-size` a container's log may ask, in bytes |
| `ulimits` | none | Ulimits that may be set, by name (e.g. `nofile`) |
| `max_memory` | — | When set (bytes, at least 6 MiB): every container has a memory limit up to this, and its swap is bounded by it: `MemorySwap` (memory and swap together) unset, as Docker bounds it by default, or between the limit and twice it, never `-1` (unlimited). On `container.update`, a limit left out stays the container's own, and one given is checked the same way |
| `max_pids` | — | When set: every container has a process limit up to this |
| `protected_images` | none | Image name prefixes (ending with `/`) a scope may use only within its own `images` |
| `egress` | — | `none`: every scope's containers and builders join only internal networks (see [egress](#egress)). An empty one is refused |

A container's configuration is read field by field with Docker's own types: each field is either free (it has no power over the host or other scopes: the command, environment, user, health check, restart policy, CPU shares…), checked by a rule, or refused when set. A field a newer Docker adds is refused until YorvoGate is updated for it. Empty maps and lists ask for nothing, as Docker reads them, but for `MaskedPaths` and `ReadonlyPaths`, where an empty list unmasks `/proc`.

## Pulls (scoped listeners)

Which registries the daemon may reach for a scope, and which platforms a scope may pull. Only Docker Hub is allowed unless you list others.

| Key | Default | Meaning |
|---|---|---|
| `registries` | `[docker.io]` | The registries a scope's pulls, distribution inspections and searches may reach. Each is a host, with a port if it has one (`registry.example.com`, `registry.local:5000`, `10.0.0.5:5000`, `[::1]:5000`), matched exactly, in any case. There are no wildcards, schemes or paths, and an empty list is refused. `docker.io` is also `index.docker.io` and `registry-1.docker.io` |
| `platforms` | none | Platforms a pull may name besides the host's own, written as containerd writes them (`linux/arm64`, `linux/arm/v7`) |

- **Which registry a request reaches is read as Docker reads it.** For a pull (`fromImage`) and a distribution inspection, the first part of a name with a `/` is a registry when it's `localhost`, has a `.` or a `:`, or isn't all lowercase. Anything else is on Docker Hub. For a search (`term`), only `localhost`, a `.` or a `:` make one. A request for a registry the listener doesn't list is refused before Docker is asked.
- **Loopback, link-local and private addresses are refused unless listed**, as every registry is: `localhost`, `127.0.0.1`, `169.254.169.254` and `10.0.0.5:5000` each work only if they're in `registries`. YorvoGate doesn't resolve names: a listed host is trusted whatever it resolves to.
- **List only a registry you trust with every scope's images.** On Docker's containerd image store, a pulled image is made of the blobs its manifest names, and Docker doesn't fetch a blob it already has. A registry that serves manifests naming blobs the puller can't read could give a scope another scope's layers. Docker Hub and ghcr.io refuse such manifests. A registry also decides where the daemon fetches blobs from (it may redirect them).
- **A registry is listed for the whole listener, never for one scope.** A scope's `images` namespace on a registry the listener doesn't list (`ghcr.io/jane/`) doesn't allow that registry. `yorvogate check` gives a notice for each such scope.
- **A pull's platform is the host's, or one listed.** The host's is Docker's own, from its version (`Os`, `Arch`). A `platform` is read with containerd's table (`linux/x86_64` is `linux/amd64`, `linux/aarch64` and `linux/arm64/v8` are `linux/arm64`, `linux/armhf` is `linux/arm/v7`). It's refused in uppercase, as an OS or architecture alone, or as anything else that isn't `os/arch` or `os/arch/variant`. On the classic image store, pulling another platform changes what a shared name runs for every scope. Docker's version gives no variant, so a 32-bit `arm` host is taken as `linux/arm/v7`: on an ARMv6 host, list `linux/arm/v6` to pull the host's own, and know that `linux/arm/v7` is allowed though the host can't run it. If Docker's own platform can't be read, a pull that names a platform is refused, saying why. One that names none isn't. The `platform` of a save, load, inspection, history or container create isn't checked: it chooses among what Docker already has, under names the scope may use.
- **Only what the daemon fetches is covered.** A scope's builder fetches a `FROM` image over its own container's network, and any of its containers can reach whatever that network reaches. Restricting that is egress control: the networks you give scopes, and the host's firewall.

## What a scope may do

| Endpoints | Allowed |
|---|---|
| `_ping` | Yes |
| `version` | Docker's version, API versions and platform, and its Engine's; not the kernel's, build details, or containerd's, runc's and docker-init's versions |
| `info` | An allow-list of Docker's answer: its version, OS type and architecture, image store (`Driver`, and `DriverStatus`'s `driver-type`, which buildx reads), cgroup and logging settings, default runtime, the security options' names (and profile when it's `builtin`, `default` or `unconfined`, never a path), the feature flags; swarm as `inactive`; the plugins and runtimes the scope may use; and the scope's own counts (its containers, the images it may see). Not the host's name, kernel, CPUs or memory, Docker's root, proxies, registry configuration, labels or warnings, other scopes' activity, or any field a newer Docker adds |
| Containers: create | With the rules above; its name starts with a prefix of its scope, it carries the owner label; its image is one it may read, as for an inspect, by name or ID, and its image's own labels don't mark it as another scope's (Docker merges them into the container) |
| Containers: inspect, logs, stats, start, stop, kill, wait, attach, archive, delete, rename… | Its own only (by the owner label); a rename keeps a name of its own. Its builders: inspect only. What runs code in a container, reads or writes its files or lists its processes (start, restart, unpause, attach, archive, export, top, exec), and a create that joins it, only in one that has nothing a scope may not have: [a container made elsewhere](#a-container-made-elsewhere) |
| Exec: create, start | In its own containers, never privileged. In its builders, only `buildctl dial-stdio` (no resize, no inspect) |
| Containers: update | New limits, checked as at create |
| Containers, networks, volumes: list | Only its own: its owner label is added to the request's filters, and what another scope's owner label also marks is left out of Docker's answer (after Docker applied a `limit`, so a list may have fewer). Only the [filters listed below](#filters) |
| Exec: create, start, resize, inspect | In its own containers only (as above), never privileged |
| Networks: create | A bridge of its own: its name and owner label, no driver options, the default IPAM, inside its `subnets` when it has some, or else with no address named (`Subnet`, `IPRange`, `Gateway`, `AuxiliaryAddresses`): Docker picks them |
| Networks: inspect, connect, disconnect | Its own, and the shared networks its scope names (with only its aliases and addresses there); an inspection lists only its own containers, and has only the fields that describe the network itself: not how many of its addresses are in use (`Status`), nor the swarm's `Services` and `Peers`, nor any field a newer Docker adds |
| Networks: delete; volumes: inspect, delete | Its own |
| Containers, networks, volumes: prune | Only its own: its owner label is added to the filters, and what another scope's owner label also marks is left alone ([an object two scopes' labels mark](#an-object-two-scopes-labels-mark)) |
| Volumes: create | A local volume of its own: its name and owner label, no driver options (with them, a local volume mounts any host path) |
| Images: list | Without other scopes' images (any name in a protected namespace not its own), without nameless leftovers, and without an image [too large to list](#an-image-too-large-to-list). Only the [filters listed below](#filters). Each has only the fields that describe the image itself, as an inspection does: which containers run it, how many, and what it shares with other images are answered as Docker answers what it didn't calculate (`Containers` and `SharedSize` are `-1`), and a name the scope may not see is left out wherever Docker gives one (`RepoTags`, `RepoDigests`, `Identity`, a descriptor's annotations). An inspection has no `Metadata`: its `LastTagTime` is when anyone last tagged the image. A field a newer Docker adds is left out |
| Images: inspect, history, save, distribution | By name or [ID](#names-and-ids), when the image has a name the scope may see (not in another's protected namespace). An image with no name left, such as the one a rebuild replaced, is no one's. A distribution inspection reaches only a registry in [`pulls.registries`](#pulls-scoped-listeners) |
| Images: pull | By name, from a registry in [`pulls.registries`](#pulls-scoped-listeners), of the host's platform or one in `pulls.platforms`, not into another's protected namespace; never an import (`fromSrc`) |
| Images: tag, delete | Only names in its own image namespaces (its scope file's `images`): any other name may be another's to run |
| Images: load | The archive is kept in [the image spool](#the-image-spool) (up to `load_limit`, within the spool's bounds) while every name it gives, whichever image store Docker has, is checked: only names in its own namespaces. That's `manifest.json`'s tags and `repositories` (the classic store), and each image `index.json` lists, by its `io.containerd.image.name` or else its `org.opencontainers.image.ref.name` as it is, a bare one too (the containerd store). The archive must also hold every blob its `index.json` and `manifest.json` reach (nested indexes, manifests, configs, layers, attestations), each matching its digest and size: an archive that refers to content it doesn't hold is refused, naming the first digest. A pulled multi-platform image saved without `--platform` names platforms it lacks, so save it with `docker save --platform linux/<arch>`, or pull every platform first. Every entry must be a regular file or a directory: an archive with a link or special entry is refused, since it could make Docker read a name or blob the check never saw (Docker 24 and earlier wrote a symlink for a layer shared between images; Docker 25 and later save without them, so re-save the image to load it). Plain, gzip and bzip2 archives (xz and zstd are refused), in a POSIX, PAX or GNU tar, whose first entry's name starts with printable characters, and with nothing but padding after its end |
| Images: search | On a registry in [`pulls.registries`](#pulls-scoped-listeners) |
| Everything else | No: push, prune, commit, import, build, events, auth, plugins, swarm, BuildKit sessions |

### A container made elsewhere

A container's owner label says which scope it's for, not that YorvoGate made it. An orchestrator may make one for a scope on a trusted listener, or one may exist before its scope does, with settings a scope may not ask for: the host's namespaces, devices or paths, more capabilities (beyond the listener's and what it makes [approvable](#asking-a-person), which stay in the container's own namespaces), another runtime than Docker's default and the listener's `runtimes`, annotations (a runtime may act on them), another container's cgroup, unconfined security options, `/proc` or `/sys` paths that every Docker masks left open, legacy links, or a volume that isn't its own. Running code in such a container would give them to the scope. So the scope may inspect it, read its logs, stop it and remove it, but whatever runs code in it, reads or writes its files or lists its processes, and a new container that joins its namespaces or volumes, is refused (`scope.container-host-access`), naming what it has. Recreate it through the scope's listener. A privileged exec that a trusted client created in a scope's container is refused the same way: the scope may inspect it, but not start or resize it. **Docker's default capabilities and a missing `no-new-privileges` aren't refused**, though a create on a listener with `drop_all_capabilities` or `no_new_privileges` must drop and set them: they stay in the container, but on a shared network `NET_RAW` lets it forge packets. An orchestrator that makes containers for a scope should drop them itself. What a container's create refuses but that gives what runs in it nothing more (published ports, kernel parameters, a cgroup parent, a log driver, limits) isn't checked again. A container is read as Docker reports it, so one made with none of those settings has none. A capability the listener makes approvable counts as approved on a container the orchestrator gave it to: the scope may exec in it with no person asked.

**An image with no name is no one's.** Docker doesn't record who built or loaded an image, and a label on it is whatever its build or its registry put there, so YorvoGate knows an image's owner only by its names. A rebuild moves the name onto the new image, and the old one then has none: to keep it (to roll back to), tag it before rebuilding, while it still has its name (`docker image tag quire-sites/jane/web:1 quire-sites/jane/web:before-update`). By its ID, the scope doesn't see it once its last name is gone; a trusted listener does.

Another scope's objects are answered as Docker answers objects that don't exist, and in about the same time: a refusal is held until it has taken as long as the slowest of the endpoint's last 256 decisions that found an object (at most 250 ms), so how long Docker takes to look up a name tells little of whether it's another's (the [threat model](threat-model.md#out-of-scope) says how little). A request allowed isn't held. A request names its object by the full ID YorvoGate checked, so what Docker acts on is what was checked.

Its volumes are the ones Docker says it mounts. Each must be a plain local volume that's the scope's by its label, whatever its name is now, or one with no owner's label that only the scope's own containers mount, stopped ones included: an anonymous volume, or one `docker run -v name:/path` made before YorvoGate labeled it.

### What a container has on its networks

A container's networks, and its aliases, addresses, hostname and name on a shared one, are checked when it's created or connected, and again **each time it starts** (start, restart, unpause). In between, they may stop being the scope's: its scope file loses a shared network, an alias or an address, another scope arrives whose prefix covers the name, or a network the container has only by name (Docker looks it up at the container's first start) is another's by then. The start is then refused (`policy.network`), saying what the container has: recreate it, as `docker compose up` does with `--force-recreate`. A create that joins such a container's network is refused too.

A container that's running keeps what it has: YorvoGate doesn't stop or disconnect it. Nor does it always end with the container's process: with a restart policy, Docker starts the container again itself, without asking YorvoGate, when its process ends (which the scope can bring about) or when Docker restarts. Stopping it (`docker stop`), removing or recreating it, or disconnecting it from the network through a trusted listener ends it. The scope's status lists it in [`withdrawn`](#scope-status), and `check --docker` warns of it, so an orchestrator that takes something from a scope can recreate its containers.

A shared network that carries another scope's owner label is that scope's, whatever the scope file says: joining it is refused.

### Names and IDs

A scope names a container, a network or an image by its whole name, its whole ID, or at least the first 12 digits of its ID, which is what `docker ps`, `docker network ls` and `docker image ls` print. This holds wherever a request names one: in its path, its body (`--network`, `--pid container:…`, `--volumes-from`) or its filters. Docker also takes fewer digits, when only one object of the whole host has them. YorvoGate answers those as an object that doesn't exist, whatever Docker has, and says that an ID needs 12.

### Filters

A list or a prune takes the filters Docker 29 has for it, and any other is refused (`query.invalid`), so one a newer Docker adds stays closed until YorvoGate lists it. These are read by YorvoGate first:

| Filter | Of | What it takes |
|---|---|---|
| `before`, `since` | containers | One of the scope's own containers. Any other is answered as one that doesn't exist |
| `before`, `since` | images | An image the scope may inspect. Any other is answered as one that doesn't exist |
| `ancestor`, `before`, `since` | all | At most 100 values, each looked up once |
| `ancestor` | containers | An image the scope may inspect. Any other lists nothing, and so does the ID of an image with no name left, even when a container of the scope's own still runs it |
| `id` | containers | 12 to 64 of an ID's digits. Anything else is refused |

### Query parameters and headers

**Query parameters: an allow-list, and an unlisted one is refused.** Each endpoint a scope may use forwards the query parameters Docker reads for it, and refuses any other, so a parameter a newer Docker adds stays closed until YorvoGate lists it. Most parameters are Docker's to read (a log's `tail`, a stop's `t`, a `platform`); the rule reads the rest (a create's `name`, a list's `filters`, a pull's `fromImage`). A parameter given twice is refused, except `names` on `image.save-many`. Some parameters Docker reads are refused outright:

| Endpoint | Refused | Why |
|---|---|---|
| containers: start | `checkpoint`, `checkpoint-dir` | Restoring a checkpoint; `checkpoint-dir` names a folder on the host |
| containers: delete | `link` | It removes a legacy link by name, not the container checked |
| images: delete | `platforms` | Docker deletes a platform's content from every image that has it, other scopes' too |
| images: pull | `fromSrc`, `repo`, `message`, `changes` | An import's |
| images: list | `filter` | The filter of API versions before 1.25 |

A pull's `platform` is checked: the host's, or one in [`pulls.platforms`](#pulls-scoped-listeners).

**Headers: an allow-list, and an unlisted one isn't forwarded.** Docker gets only the headers it reads that YorvoGate lists, copied from the request: `User-Agent`, `Accept`, `Accept-Encoding`, `traceparent`, `tracestate` and `baggage` everywhere, `X-Registry-Auth` on a pull and a distribution inspect only, `Upgrade` and `Connection` on attach and exec start only, and a WebSocket's handshake (`Sec-WebSocket-Key`, `Sec-WebSocket-Version`, `Sec-WebSocket-Protocol`) on `container.attach-websocket` only. Any other header (a proxy's `Via` or `X-Forwarded-For`, a client's `X-Request-Id`) is left out, without refusing the request, and named in the decision's log line (`headers_not_forwarded`, the first 20, and `headers_not_forwarded_more` for how many others); the first time each name is seen on a listener, it's also a warning, for the first 100 names. A listed header given twice, under any spelling of its name, or longer than its limit is refused. `Content-Type` is YorvoGate's own, from what it forwards. A trusted listener forwards the client's headers as they come, YorvoGate's own aside.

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

`<scopes>/<name>.json`, one per scope. The name: lowercase letters, digits, `_`, `.` and `-`, up to 63 characters. The file must be a plain file (not a link) that only its owner can write. YorvoGate reads the scope folders again every 2 seconds, and at once on `SIGHUP`; a change takes effect then. Write a scope file by renaming a complete file over it (write `jane.json.new`, then `mv` it to `jane.json`), so YorvoGate never reads half of one.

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

- `version`: the format, `1`. A scope file without one is refused, as one that isn't valid is (YorvoGate 0.4 and earlier read it as version 1). See [formats and versions](#formats-and-versions).
- `token_sha256`: the SHA-256 of the scope's token, 64 lowercase hex digits. The client sends the token itself. Optional where each scope has its own socket ([scope sockets](#scope-sockets)), and where its client certificate is the scope ([mTLS](#tls-and-client-certificates)), or when `tokens` has one.
- `tokens` (optional): more tokens, each `{"sha256": "<its SHA-256>", "expires": "<RFC 3339, optional>"}`. At most 8 with `token_sha256`, and no digest listed twice. Each is the scope until it expires; past `expires` it's refused like a wrong token, and what it had open ends at the next read. See [rotating a token](#rotating-a-token).
- `peer_uids` (optional, on a unix address): the user IDs whose connections may be the scope, at least one: an empty list is refused. See [peer users](#peer-users).
- `owner`: the label (and its value) that marks the scope's objects. For Compose projects, `com.docker.compose.project` and the project's name. An object is a scope's by this label only, never by its name. What a scope creates must carry it, and no other scope's owner label; a volume that creating a container makes gets it from YorvoGate, whether a mount or a bind (`docker run -v name:/path`) names it. Docker then shows that bind among the container's mounts. Not labeled: an anonymous volume (`-v /path`, an image's `VOLUME`). A bind with an SELinux mode (`:z`, `:Z`), which no mount can say, is refused when its volume doesn't exist: create the volume first.
- `prefixes`: what the names of the containers, networks and volumes it creates start with. Each ends with `-`, `_` or `.`, so `jane-` never matches `janet-…`. A container may also take the name Compose gives one it recreates, 12 hex and `_` before one of the scope's names (`f5dba3e4fa27_jane-php-1`), so no prefix may start with 12 hex and `_`.
- `images` (optional): its own image namespaces, as prefixes ending with `/`: it may use images there even where the listener protects them.

Scopes' names may nest, as Compose projects' do (sites `jane` and `jane-blog`): a name belongs to the scope with the **longest** prefix it starts with. While scope `jane-blog` exists, `jane` can't create `jane-blog-php-1` or `jane-blog_default`, nor `jane-BLOG-php-1`: Docker's DNS doesn't tell cases apart, so another scope's prefix covers a name in any case, while a scope's own must match as written. Image namespaces nest the same way. This holds across scoped listeners: they share one Docker, so YorvoGate decides every scope's names, images and labels over all of them, as if their scope files were in one folder. The same scope name on two listeners (one folder served by token and by socket) is one scope, with one owner label: where its files in two folders say different owners, the one whose owner it had keeps working and the other is refused; both are when neither had it. To change such a scope's owner, change both files: until the second agrees, the one changed first is refused, and the scope's requests on that listener with it.

Two scopes may not share an owner label, a prefix, an image namespace or a builder, on one listener or two. The scope that held it first keeps it and the other is refused (its requests fail); two new scopes that collide (or two at a start without a [state file](#the-state-file)) are both refused. Files' times play no part. `yorvogate check` names every scope it refuses, and why.

A scope file that isn't valid (or that conflicts) is refused alone: its requests fail and its socket closes, the other scopes keep working, and YorvoGate keeps running. **It keeps what it claimed:** the owner label, prefixes, image namespaces and builders it last had while valid stay its own, so while `jane-blog.json` is half-written or wrong, `jane` can't create `jane-blog-php-1` or tag over `quire-sites/jane/blog/`. Its claims go when its file does. With a [state file](#the-state-file) they're held across restarts too; without one, a scope file that isn't valid when YorvoGate starts claims nothing until it's fixed. (Until 0.2.2, a refused scope's names were its neighbour's at once.)

One case is left to the orchestrator: if tenant `jane` has a Compose service named `blog-php` before a scope `jane-blog` exists, its container `jane-blog-php-1` is jane's. Once `jane-blog` arrives, `jane-blog`'s Compose project can't take that name. Nothing crosses between the scopes, since ownership is by label, but it's a denial of service. An orchestrator that lets tenants pick nested names should refuse dashes in service names.
- `networks` (optional): shared networks it may join besides its own, each with the `aliases` it may take and the `addresses` it may ask for there (none if left out). An alias is written as Docker's DNS keeps it: lowercase letters, digits, `-` and `_` (Compose's `demo_x-php-1`), labels of 1 to 63 characters separated by `.`, 253 in all. A container may take it in any case (`WEB` is `web` to Docker), never with a trailing dot (`web.` is another name to Docker), and no label of an alias may be of a container ID's form (12 hex digits). An alias with a dot is the scope's on that network, as a prefix is: another scope listing it there collides. One under a scope's prefix is that scope's container's name, which no other scope may list. A bare name (`web`, a Compose service's) is shared: see the [threat model](threat-model.md#out-of-scope). A container's hostname is one of its DNS names on every network it joins, as its name and aliases are, so on a shared network it's one of the scope's names (under its prefixes) or one of its aliases there, or it's left unset (Docker then makes it the container's short ID). On the scope's own networks it's free, as aliases are. Otherwise the create, or the connect of a container with that hostname, is refused (`policy.network`). Compose gives each container its own name as an alias on every network it joins, `compose run`'s one-off containers included, whose names are random (`demo-php-run-1a2b3c4d5e6f`). So a one-off on a shared network is refused (`policy.network`) unless it runs with a fixed `--name` that the scope lists among the network's aliases.
- `certificates` (optional, on an mTLS listener): its client certificates' public keys, each `{"sha256": "<the SHA-256 of the SubjectPublicKeyInfo>"}`, 1 to 8 of them: an empty list is refused. When listed, only those certificates are the scope. To let none in, remove the scope file. See [TLS and client certificates](#tls-and-client-certificates).
- `egress` (optional): `none` keeps its containers and builders on internal networks only. An empty one is refused. See [egress](#egress). The listener's `containers.egress: none` does the same for every scope.
- `expires` (optional): when the scope ends, in RFC 3339 with its zone (`2026-12-03T14:00:00Z`). An empty one is refused, here and in `tokens`. See [expiring a scope](#expiring-a-scope).
- `on_expiry` (optional, only with `expires`): what happens then. `refuse` (the default), or `remove` where the listener allows it. See [removal at expiry](#removal-at-expiry).
- `subnets` (optional): where its networks' addresses must be, in CIDR form: each network it creates names its subnet, inside one of these. Without `subnets`, its networks name no addresses, and Docker picks from its own pools: a request that names a subnet, an address range, a gateway or an auxiliary address is refused (`policy.network`). List only ranges nothing else uses, on the host or on the networks it reaches: Docker routes the host's own traffic for a network's subnet to that network.
- `builders` (optional): its BuildKit builders, by exact name (no wildcard), each one scope's only, and outside every scope's prefixes (`buildkit-jane`, not `jane-buildkit`): a name a prefix covers is a container's of that scope, and the file is refused. See [builders](#builders). 0.1's `containers` key is refused: a container a scope "used" was fully its own, privileged or not.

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

One scope can't starve the others. On a scoped listener, each scope may hold so much, and every scoped listener's connections together are bounded, whatever the number of scopes:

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

- **A scope's requests** (`limits.requests`, by default 64): its requests being decided or answered, an open stream (attach, exec, logs that follow, events, a pull's progress) counted for as long as it's open. One more is refused with 429 (`scope.too-many-requests`) and `Retry-After`. Set it together with the container's memory limit: an answer being read takes the gate memory ([how much](threat-model.md)). A Compose project's `up` has about one request per service in flight at once, plus `logs -f` and `events`; `yorvogate_requests_in_flight` (with `admin.scope_labels`, by scope) shows a real peak. It bounds what a slow client holds too: an upload that trickles in holds one of its scope's requests for as long as it lasts. The 60-second stall on an image archive or an archive put into a container ends only a body that stops arriving.
- **A scope's connections** (`limits.connections`, by default 64). On a token or mTLS listener a connection is a scope's from its first authenticated request, and stays that scope's: a request on it with another scope's credentials is refused (`scope.connection-bound`) and the connection closed. A scope's connection past its limit is refused with 429 (`scope.too-many-connections`) and closed. On `scope_sockets`, a scope's socket accepts that many connections at once, and the next waits.
- **Every scoped listener's connections** (`limits.connections` at the top level, by default 4096): a bound on file descriptors. Past it, a new connection on any scoped listener waits until one closes. Trusted listeners and the admin listener aren't counted (each keeps its own 256), so `/readyz`, `/metrics` and an operator's listener are answered when scopes hold every connection. Past the bound, each scoped listener (each scope's socket) holds the one connection it accepted until a slot is free, before reading its request. **File descriptors:** a socket per scope and per listener, one waiting connection per scoped listener, `limits.connections` + 256 × (trusted listeners + admin) served, and as many again to Docker. At 10,000 scopes with the defaults that's about 10,000 + 10,000 + 2 × 4,096, so give YorvoGate's process a limit well above it (Go raises its soft limit to the hard one; a container's default hard limit is far higher).
- **Connections that haven't authenticated** on a token or mTLS listener: at most 256 at once, the listener's own bound. A connection that becomes a scope's no longer counts there, so connections that never authenticate can hold back new connections, never a scope's open ones. A trusted listener's 256 are all of its connections.

`limits` on a scoped listener changes with a [reload](#reloading-the-configuration): a lowered limit applies to the next request, and those in flight finish. The top level's needs a restart.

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

**What may be approved: `approvable`, a second policy, wider and bounded.** A request that breaks the listener's policy but keeps within `approvable` is asked. Anything beyond `approvable` is refused, as without it, and nothing is asked. A request with any other problem (privileged, a host path or namespace, a device, another scope's object, a security option, a mount, a network…) is refused without asking, even if its other problems are approvable: a person is never asked to approve half a request.

- `capabilities` (optional): capabilities that may be added on approval. Only these can ever be approvable, each because what it gives stays in the container's own namespaces and cgroup: `NET_ADMIN`, `NET_RAW`, `NET_BROADCAST`, `IPC_LOCK`, `SYS_NICE`, `SYS_RESOURCE`, `LINUX_IMMUTABLE`. Any other (`SYS_ADMIN`, `SYS_PTRACE`, `SYS_MODULE`, `SYS_TIME`, and any a newer kernel adds) can never be approved, and `check` refuses it. One `containers.capabilities` allows already is refused too.
- `max_memory`, `max_pids` (optional): the largest limits on approval. Each needs the listener's own (`containers.max_memory`, `containers.max_pids`), and must be above it. A limit is still required: a container without one is refused, not asked.
- `registries` (optional): registries a pull may reach on approval, besides `pulls.registries`.

Only a container's create and update, and a pull, are ever asked. Everything else is allowed or refused as without `approvable`.

**An ask.** The answer to an asked request is a refusal (403, `approval.pending`) with the ask's id, after waiting up to `hold` for an answer:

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

**What's approved is one request, byte for byte.** An ask is for its request's key: the HMAC-SHA-256 of what YorvoGate would forward to Docker (the listener, its policy, the scope and its file's SHA-256, the method, endpoint, path, query and registry credentials, and the body YorvoGate re-encodes from the checked request), each field given with its length, under a secret YorvoGate makes at random when it starts and never writes anywhere. A key logged or shown can't be recomputed from what's known of a request, so it says nothing of its registry credentials. So:

- an approval runs only that request. Another body byte, query parameter, path, scope or listener is another ask;
- **it runs once.** It's used as the request is forwarded, before Docker answers. If Docker then fails, a new approval is needed;
- a request approved while it waits is decided again before it runs, on the configuration, the scope's file and Docker's defaults in effect by then, and runs only if it would forward exactly what was approved. Docker's state can change in the meantime (a network removed, a name taken): then it's asked again;
- **an approval ends with its scope's file.** When the file changes in any way, goes, stops being valid or expires, the scope's asks and approvals end, so another scope of the same name never uses one;
- a [reload](#reloading-the-configuration) that changes a listener's policy (its `containers`, `pulls`, `approvable`, or `approvals` other than its `webhook`) expires the listener's asks and approvals. A restart forgets them all: they're kept in memory only, and never in the state file.

**What a person sees: the request's effects, never its command.** An ask says what the request asks beyond the policy, decoded from Docker's own types, and the rest of what it does:

```
{"approval_version": 1, "id": "4zq…", "listener": "sandbox", "scope": "agent-17", "endpoint": "container.create", "state": "pending",
 "asked": "…", "expires": "…", "request_key": "9c1…",
 "effects": {"asks": [{"kind": "capability.add", "value": "NET_ADMIN", "field": "HostConfig.CapAdd[0]", "policy": "capabilities allowed: none"}],
             "context": {"container": "agent-17-tools", "image": "python:3.13", "networks": ["agent-17_default"], "mounts": 1, "memory": 1073741824, "pids": 256, "host_access": false},
             "summary": "Creates the container agent-17-tools of scope agent-17 (image python:3.13), with the capability NET_ADMIN. No host access; 1 mounts of its own; networks agent-17_default."}}
```

`asks` kinds are `capability.add`, `limit.memory`, `limit.pids` and `registry.pull`. An environment, a command, an entrypoint, labels and registry credentials are never shown, not even in part. The format is [`yorvogate-approval.v1.schema.json`](../schemas/yorvogate-approval.v1.schema.json), open for additions.

**Who approves: the users in `admin.approver_uids`, on the admin listener's unix socket.** Without it, root alone. Each `/approvals` endpoint checks it, the list included, by the user the kernel names for the connection (in a user namespace, as YorvoGate's own sees it); whoever else may connect gets the [monitoring](#monitoring) only. `check` says who may. A reload changes it.

YorvoGate's image runs as user 65532, which isn't root: without `approver_uids`, `yorvogate approvals` run inside its container (`docker exec`) is refused. Either run the command on the host as root, against the socket in its mounted folder, or list 65532. With 65532 listed, anyone who can exec into that container can approve.

Asks are listed and answered on that socket, never on a listener a scope reaches, so an agent can't approve its own requests: a scope's container can't mount a host path, the admin socket's included. `check` refuses `approvable` on a listener when the admin listener isn't on a unix socket (a TCP one, even on loopback, any local process could reach).

```
yorvogate approvals list                        # the asks waiting, and those approved and not yet used
yorvogate approvals show 4zq…                   # one, with its effects
yorvogate approvals approve 4zq… --by "Ana"     # or deny
```

**Told of an ask: the webhook (optional).** With `approvals.webhook`, each new ask is posted to its `url` as it's made, so a person needn't watch `approvals list`. The post only tells: the answer to it is ignored, and an ask is answered on the admin socket alone. A post that fails, or never comes, changes nothing but who hears of the ask: its request is refused when its hold ends, as without a webhook.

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

**Only what shows as it is:** a request isn't asked, and its refusal stands, when a name in it (the container's, the image's, a network's, the registry's or the platform's) holds anything but printable ASCII without a space, is longer than 512 bytes, or has a login in it, or when what it does takes more than 1 KiB to say. `show` prints what's asked before the sentence with those names.

With `--json`, the command prints what the socket answers. The socket's endpoints are `GET /approvals`, `GET /approvals/<id>` and `POST /approvals/<id>` with `{"decision": "approve" or "deny", "by": "<who>"}`. The user who answered, as the kernel names the socket's peer (`peer_uid`), is who decided. `by` (at most 128 characters) is a note beside it, never checked.

**Logged:** each ask's events are `approval` lines, with `event` (`asked`, `shown`, `approved`, `denied`, `used`, `expired`, `too-many`, and with a webhook `webhook-sent` or `webhook-failed`), `listener`, `scope`, `endpoint`, `approval_id` and `approval_key`; `summary` when it's asked; `peer_uid` when it's shown for the first time, and with `approver_note` (the answer's `by`) when it's answered; `why` when a reload's policy change expired it (`policy-changed`), or its scope's file did by changing, going or expiring (`scope-changed`), or a post failed (`timeout`, `unreachable`, `status` with the receiver's `status`, `busy`, `secret`, `too-large`). The time between `shown` and `approved` or `denied` is how long a person took to decide. A request run on an approval is logged `allowed` with its `approval_key`, and an asked one `refused` with its `approval_id`. `yorvogate_approvals_total` and `yorvogate_approvals_pending` count them.

**What asking doesn't protect against:** a webhook receiver that shows a person something else than it was posted (a post is signed, but what a chat tool displays isn't YorvoGate's: the admin socket's `show` is), a person who approves something harmful (`approvable` bounds what they can approve: choose it as the most you'd ever allow), an account in `approver_uids` (it may approve anything approvable), and what an approved image does once it runs (an ask names the image; it doesn't inspect it).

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

## Builders

A scope builds images through a BuildKit builder the orchestrator runs for it: a container named in the scope's `builders`. The scope reaches BuildKit through it and nothing more:

- It may inspect the builder, create an exec of exactly `buildctl dial-stdio` (no user, environment, working directory or TTY), and start that exec. That's all buildx's `remote` driver sends. Everything else is refused: other commands, exec resize and inspect, archive, attach, logs, start, stop, delete, and joining its namespaces or volumes (`PidMode`, `IpcMode`, `NetworkMode: container:…`, `VolumesFrom`). A builder is never one of the scope's own containers, whatever its labels.
- YorvoGate inspects the builder on each use, and accepts it only if it's configured as below. Otherwise every use is refused, naming what failed:
  - not privileged; no added capabilities; no devices, device requests or device cgroup rules;
  - under Docker's default runtime, or one of the listener's `runtimes`; no annotations (`--annotation`), which a runtime may act on;
  - no binds or host paths (volumes and tmpfs only), and each volume a plain `local` one, without driver options (one with `type=none,o=bind,device=…` is a host path); no host namespaces (PID, IPC, UTS, user, cgroup, network `host`), and none of another container's, nor its cgroup; no legacy links; no published ports; no `Sysctls`;
  - it runs as a numeric user other than root's, from 1 to 2147483647, with or without a group (`moby/buildkit:<version>-rootless` runs as `1000:1000`). A user's name is refused: the image says which ID it has;
  - its security options only `seccomp=unconfined`, `systempaths=unconfined`, `no-new-privileges=false`, and `apparmor=<a profile in the listener's builder_apparmor_profiles>`. YorvoGate sees only a profile's name, so the operator vouches for each name listed. `apparmor=unconfined` is accepted only if listed.
- These options widen the kernel's attack surface for an unprivileged, capability-less process: the accepted risk of builds on a shared kernel.
- `allow_privileged_builders: true` accepts any builder. A privileged builder is root on the host for whoever can exec into it: never for tenants.

The orchestrator creates the builder on its trusted listener (buildx's `docker-container` driver always makes privileged builders), with BuildKit's rootless image, pinned:

```sh
docker run -d --name buildkit-jane \
  --security-opt seccomp=unconfined \
  --security-opt apparmor=yorvogate-buildkit-rootless \
  --security-opt systempaths=unconfined \
  --security-opt no-new-privileges=false \
  -v buildkit-jane-state:/home/user/.local/share/buildkit \
  moby/buildkit:v0.34.0-rootless@sha256:65eca3c01cd1180c8f64565c4e3c5983af5145818b0e6fa863385d099eb73855
```

`no-new-privileges=false` is there for a hardened daemon (CIS: `"no-new-privileges": true` in daemon.json), which runs every container with `no-new-privileges` unless it opts out: rootless BuildKit can't map its users under it (`newuidmap: Could not set caps`). Elsewhere it changes nothing. A builder with `no-new-privileges` itself is refused, since it couldn't start.

On Ubuntu 24.04 and later, unprivileged user namespaces are restricted by AppArmor (`kernel.apparmor_restrict_unprivileged_userns=1`), and rootless BuildKit doesn't start under `apparmor=unconfined`. Load YorvoGate's profile for it, `yorvogate-buildkit-rootless`, and list it in the listener's `builder_apparmor_profiles`. It grants only `userns`, which is all the restriction takes away:

```
abi <abi/4.0>,
include <tunables/global>

profile yorvogate-buildkit-rootless flags=(unconfined) {
  userns,
}
```

Each release carries it, in its `SHA256SUMS` (signed, as the [install guide](installation.md#the-binary-instead-of-the-image) shows), so take the copy of the version you run:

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

The scope uses the builder with buildx's `remote` driver, on its own [socket](#scope-sockets) (buildx sends no header tokens on its own connections). In the scope's `DOCKER_CONFIG`, a context whose endpoint is the scope's socket must be both the current context and the builder's, since `--load` sends the image to the current endpoint (where `image.load` checks its names against the scope's `images`):

```sh
export DOCKER_CONFIG=/srv/scopes/jane/docker
docker context create scope --docker host=unix:///run/yorvogate/sites/jane.sock
docker context use scope
docker buildx create --name jane --driver remote 'docker-container://buildkit-jane?context=scope'
docker buildx build --builder jane --load -t registry.example.com/tenants/jane/app:1 .
```

On a listener with an address, a client sends its scope with each request. With the Docker CLI or Compose, through its `config.json` (`DOCKER_CONFIG` pointing at the scope's own folder):

```json
{"HttpHeaders": {"X-YorvoGate-Scope": "jane", "X-YorvoGate-Token": "<the token>"}}
```

Each request is decided on the scope files as last read. A scopes folder that can't be read (an error in the log and in `/readyz`) keeps the scopes it had, and their claims, until it can: `expires` still ends them, and nothing is [removed at expiry](#removal-at-expiry) meanwhile. The other listeners' folders are read as ever. A request already being answered ends at the next read when its scope file is removed, is no longer valid, no longer has the token it was allowed with (replaced, removed from `tokens`, or past its `expires`), or no longer lists its connection's user in `peer_uids`: streams (attach, exec, logs that follow) included, as a scope's socket closes on a [scope-sockets](#scope-sockets) listener. Another scope's requests go on.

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

YorvoGate 0.4 and earlier refuse a scope file with `expires` or `on_expiry`, as they refuse any field they don't know.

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

An orchestrator that writes or removes a scope file can ask YorvoGate when it's in effect, rather than sleep and hope. A trusted listener answers (a scoped listener or a scope's socket never does):

```
GET /_yorvogate/v1/scopes/<name>?listener=<scoped listener>
GET /_yorvogate/v1/scopes/<name>?listener=<scoped listener>&sha256=<the file's SHA-256>
GET /_yorvogate/v1/scopes/<name>?listener=<scoped listener>&absent
```

`listener` may be left out where there is one scoped listener. The answer ([schema](../schemas/yorvogate-scope-status.v1.schema.json), published with each release):

```
{"version": 1, "generation": 12, "listener": "sites", "scope": "jane", "file_sha256": "…", "state": "loaded", "matched": true}
```

- `state`: `loaded` (in effect; on a listener with scope sockets, its socket was open when the files were last read, unless `socket_error` is there; an expired scope's is closed), `refused` (its file isn't valid, or collides, and it holds no claims), `reserved` (refused, but the claims it last had while valid are held for it) or `unknown` (no file). `reason` says why it's refused or reserved.
- `file_sha256`: the SHA-256 of the scope file the state is about, a refused one included.
- With `sha256`, the request waits (10 seconds at most) until that listener's scope file is the one with that SHA-256, whatever its state: write the file (by renaming a complete one over it), then ask with its SHA-256, and the answer is about that file and no older one. With `absent`, it waits until the scope has no file (`unknown`). YorvoGate scans the folders at once for such a request, rather than at its next scan.
- A wait that ends without what it waited for answers **408** with `"matched": false` and the state as it is: treat it as a failure, never as the state you waited for. A match answers 200 with `"matched": true`.
- `generation` counts the snapshots of the scope files since the start: it's for information, not proof that a write is in one.
- The answer is open for additions: a release may add optional fields within version 1 (0.4 added `taken`, 0.5 `expiry`, 1.0 `withdrawn` and `socket_error`), so ignore the fields you don't know. Validate with the schema of the release you run.
- `expiry` (only when it's `loaded`, and only for a scope whose file has `expires`): `{"at": "<UTC>", "on_expiry": "refuse", "phase": "active"}`. `phase` is `active` before the expiry and `expired` from it on. With `remove`, it's then `removing`, `retrying` (something was left, or a pass over its objects failed) and `removed`, or `stopped` if its listener no longer allows removal or its file no longer asks for it. While it's `removing` or `retrying`, `left` says how many objects the last pass left; it isn't there until a pass has ended, and a restart of YorvoGate starts over. `phase` is an open list. An expired scope stays `loaded`, since it keeps its claims. See [expiring a scope](#expiring-a-scope).
- `socket_error` (only when it's `loaded`, on a listener with scope sockets): why the scope's socket couldn't be opened. YorvoGate tries again each time it reads the files. A request that waits doesn't match while it's there: it ends in 408, saying so.
- With `phase=<phase>`, the request waits (10 seconds at most) until the scope's `expiry.phase` is that one, as it does for `sha256`. Both may be given: then the file must be that one, too.
- `taken` (only when it's `loaded`, and only when there are any): the containers, networks and volumes under the scope's prefixes that carry another owner's label, each with its `kind`, `name` and `owner` (`scope <name>`, or `<label>=<value>` of an owner no scope has now). Names are compared in any case. The kinds `hostname` and `alias` are names that another owner's container has on one of the scope's shared networks (`network`): Docker's DNS answers them there with that container. Another scope made them before this one's file was valid: a shorter prefix's scope while this one didn't exist yet (jane creating `jane-shop-web-1` before site `jane-shop`), or a scope since removed. The scope can't create those names: its create is refused as taken (409), without saying whose. **Treat `taken` as a conflict to stop on, not a state to wait out**: it doesn't clear by itself. Decide what to do with the other owner's objects (through a trusted listener), or give the scope other names. If the names can't be listed, the answer is 502, never one without them. `check --docker` warns of them too. An object the scope made itself can be here too: one that another scope's owner label marks beside its own ([below](#an-object-two-scopes-labels-mark)), which is neither's until you remove it.
- `withdrawn` (only when it's `loaded`, and only when there are any): the scope's own containers that have on their networks what it may not have now ([what a container has on its networks](#what-a-container-has-on-its-networks)), stopped ones included, each with its `container` and what it `has`, in words to show and not to match on. The scope can't start them again, but Docker itself does where they have a restart policy. Have the scope recreate them; if what a running one has must end now, stop it, or disconnect it through a trusted listener.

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

Every label's values are bounded, so the series don't grow with traffic. Without `scope_labels`, they don't grow with scopes either. With it, refusals are counted per scope and code, which is what to look at per site. To scrape the unix socket, give Prometheus the socket (or a sidecar such as socat), or use loopback TCP on the host. Alerts worth having: `yorvogate_docker_up == 0`, `yorvogate_docker_defaults_safe == 0`, `yorvogate_scope_sockets_failed > 0`, `yorvogate_state_file_ok == 0`, a rise of `yorvogate_refusals_total` for a code, and `/readyz` failing for minutes.

**When Docker doesn't answer** (it's restarting), YorvoGate treats Docker's defaults as unread from that request on. Scoped requests are refused (503, `daemon.defaults-unread`) until it has read them again, which it tries about every second. So no request is forwarded under the defaults of the Docker before a restart, even one shorter than the 60-second read.

**`auth failed` lines are limited:** at most 10 a minute from one source (an IPv6 source counts by its /64) and 600 a minute in all. The rest are counted (`yorvogate_auth_log_dropped_total`), and one `auth failed lines dropped` line says how many, once a minute. The refusals themselves, and `yorvogate_auth_failures_total`, are never limited. **So are `refused` lines:** each scope has 10 a minute for each reason code and 60 in all, and all scopes together 600. Refusals that are no scope's have the same limits by listener and source, and 600 together of their own, so clients that don't authenticate can't use up the scopes' lines. A scope past its [limits](#limits) (`scope.too-many-requests`, `scope.too-many-connections`) has 10 more a minute for each of the two, from 600 of their own. The rest are counted (`yorvogate_limit_log_dropped_total`), and once a minute a `refused lines dropped` line for each scope (or `listener` and `source`) says how many were `dropped`: the 20 with the most each, the others in one line. `yorvogate_refusals_total` counts every refusal, so alert on it, not on lines.

## Logs

One JSON line per decision on standard error, in a published format ([schema](../schemas/yorvogate-log.v1.schema.json), `"log_version": 1` in each line). The format is open for additions: a later release may add optional fields within log version 1, so ignore fields you don't know. A field removed, or one whose meaning changes, is a new `log_version`. `code` is the contract for a refusal, and `reason` is free text for people.

```
{"time":"…","level":"WARN","msg":"refused","log_version":1,"request_id":"5ffb2dfacc1b6c5b769473a8fffb9d0a","source":"uid=1000","method":"POST","path":"/v1.56/containers/create","listener":"sites","scope":"jane","status":403,"code":"policy.capability","reason":"container.create jane-php-1: adding the capability SYS_ADMIN isn't allowed (allowed: NET_BIND_SERVICE, CHOWN)","decision_ms":1.9}
```

- `msg`: `allowed` or `refused` for a decision; after an `allowed` with the same `request_id`, `not forwarded` when the scope expired before the request was sent, or `Docker's answer not passed on` when YorvoGate refused the answer, each with `code` and `reason`; `auth failed` for why an authentication failed (below), `stream opened` and `stream closed` for a stream; `configuration reloaded` and `configuration not reloaded` for a [reload](#reloading-the-configuration), `stopping` and `stopped` for a [stop](#stopping); `approval` for an ask's events ([asking a person](#asking-a-person)); `scope expired`, and with removal `removed`, `not removed`, `scope removal`, `scope removed` and `scope removal stopped` ([expiring a scope](#expiring-a-scope)).
- `request_id`: the request's ID, also in its answer's `X-Request-Id` header. A client's own `X-Request-Id` (1 to 64 of `A-Z a-z 0-9 . _ -`) is logged as `client_request_id`, so an orchestrator can find its operations. It's never the gate's ID, so one client can't make its lines look like another's.
- `source`: where it came from. Over TCP, the peer's IP address and port. On a unix socket, `uid=<n>`, the connecting user as the kernel reports it.
- `listener`, `method`, `path` (cut to 256 bytes), `endpoint`, `scope` (the authenticated scope), the headers that weren't forwarded (`headers_not_forwarded`, names only, at most 20, and `headers_not_forwarded_more`).
- For a prune that another scope's objects were kept out of, or that was refused for them: `other_owners_objects` (the names of the first 10) and `other_owners_total` ([an object two scopes' labels mark](#an-object-two-scopes-labels-mark)).
- `decision_ms`: how long YorvoGate took to decide, a refusal's hold included (Docker's own time isn't in it).
- `images left out`, a warning: a list of images, or an `/info`, left out images [too large to list](#an-image-too-large-to-list). `images_left_out` is how many, and `entry_limit` the bound in bytes.
- For a refusal: its `status`, `code` ([reason codes](#reason-codes)), `codes` when it collected several problems (the first 32) with `codes_total`, and `reason`.
- **`auth failed`** follows an authentication's refusal, written after the client has its answer, so the answer's timing doesn't depend on the cause. `auth_failure` is one of `no-credentials`, `unknown-scope`, `scope-file-invalid`, `wrong-token`, `token-expired`, `peer-not-allowed`, `names-another`, `certificate-not-pinned`, `certificate-expired` and `token-on-certificate-listener`, with `claimed_scope` (cut to 64) and `source`. A client is told none of it: its answer is always `auth.rejected`, and the connection is closed (`Connection: close`), so a next request on it can't time the logging. A token is never logged, in any line.
- **Streams** (a request upgraded to a connection of its own: attach, exec, a builder's dial-stdio): `stream opened`, then `stream closed` with `duration_ms`, `bytes_in`, `bytes_out` and `by`. `by` is `ended` (the client or Docker closed it: the two can't be told apart), `revoked` (its scope or credential no longer allows it), `shutdown` (YorvoGate stopped: see [stopping](#stopping)) or `reload` (a reload removed or moved its listener). Followed logs are an ordinary answer, logged as `allowed`.
- Every value is made safe to show: a character that isn't seen, or that changes how others are (a control, a line break, a bidirectional override, a zero-width character, a filler, a variation selector, a space other than an ordinary one), is written as its code (`\u202e`). So a line can't be split or forged, read as JSON or as text. A value is cut at about 1 KiB, a list at 8 KiB, with `…`. Letters of every script stay as they are, also those that look like another or are written from right to left. Refusals are made safe the same way, each `field` too, which is cut at 512 bytes.

To keep refusals apart, for an audit trail or alerts, filter them where the log is shipped. For example `jq -c 'select(.msg == "refused" or .msg == "auth failed")'`, or with journald, `journalctl -u yorvogate -o cat | jq -c 'select(.msg == "refused" or .msg == "auth failed")'`. Every refusal and every authentication failure is a WARN line, but so are other warnings, so filter by `msg`, not by level.
