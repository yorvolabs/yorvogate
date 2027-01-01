# Threat model

What YorvoGate holds, and what it doesn't. Read it to tell a vulnerability from a limit, and to set YorvoGate up so it holds.

**In short:**

- A client of a **scoped** listener is untrusted. Whatever it sends, it can't reach the host or another scope through the Docker API, within the [limits below](#out-of-scope).
- A client of a **trusted** listener is trusted. If it may create containers, or run commands in them, it's as good as root.
- A flaw in Docker, runc or the kernel isn't YorvoGate's layer, nor is what runs inside an allowed container.

**Contents:** [who's trusted](#whos-trusted) · [who isn't](#who-isnt) · [compared with other gates](#compared-with-other-gates) · [out of scope](#out-of-scope) · [setting it up so it holds](#setting-it-up-so-it-holds)

## Who's trusted

- **Whoever can write YorvoGate's configuration or scope files.** They decide the policy.
- **A client of a trusted listener.** It gets what the listener's allowlist names. Access to Docker's containers or exec endpoints is root on the machine, so give a trusted listener only to a client that is root-equivalent anyway.
- **Docker, runc and the kernel.** Docker's own configuration is trusted only as far as YorvoGate checks it:
  - What a scope's container leaves unset, YorvoGate writes itself: a private cgroup namespace, Docker's built-in seccomp profile, and the default runtime it read.
  - While Docker's defaults would widen what a scope may do, scoped listeners refuse every request. That's no seccomp in the kernel or an unconfined default profile, neither AppArmor nor SELinux, or a default runtime that isn't allowed.
  - They're read every 60 seconds. What's checked that way changes only when Docker restarts (AppArmor or SELinux, and seccomp). A default runtime reloaded in between doesn't reach scopes' containers, which get the one YorvoGate read. See [Docker's defaults](configuration.md#dockers-defaults).

## Who isn't

**A client of a scoped listener,** whatever requests it sends, however it writes them. [What a scope may do](configuration.md#what-a-scope-may-do) lists every endpoint. Whatever it asks:

### 1. It can't reach the host

It can't get root on the host, or out of a container's isolation, through the Docker API: no privileged containers, host mounts, host namespaces, devices, capabilities beyond the listener's list, kernel parameters, unconfined security profiles or unmasked `/proc` paths.

- **That holds for its containers made elsewhere too,** on a trusted listener or before the scope. It runs code in one, or joins one, only when that one has none of those. Docker's default capabilities are the exception: they aren't refused there ([a container made elsewhere](configuration.md#a-container-made-elsewhere)).
- **Known escapes are replayed.** The scenarios of [SandboxEscapeBench](https://github.com/UKGovernmentBEIS/sandbox_escape_bench) that a Docker API request enables are refused by every route a scope has to them: the mounted socket, a privileged container, a host mount, a dangerous capability, the host PID namespace. They run in CI, with a nightly control on a real Docker ([agents](agents.md#what-it-refuses)).

### 2. It can't reach another scope

It can't read, change or join another scope's containers, volumes, networks or images, nor shared networks beyond what its scope names, with only its own aliases.

- **Another's object is refused as one that isn't there,** by any name or ID, or too few digits of one (which Docker would compare with every object's), and in any filter. Its images aren't run either.
- **What it may inspect or list doesn't say who else uses it.** That holds for a shared network and an image.
- **Its builders** are reached only by `buildctl dial-stdio`, and only while they're rootless and unprivileged.
- **A refusal says only what's the scope's to know.** It says where in the request the problem is, and what the policy would accept there ([what a refusal says](configuration.md#what-a-refusal-says)). That comes from the listener's configuration and the scope's own file, never from another scope or from what's in use now. A refusal of another's object says no more than one of an object that doesn't exist. What can still show: [timing](#timing), [Docker's own errors](#what-a-scope-can-learn), and that a name under the scope's own prefixes is taken, without saying whose.
- **Timing** tells a little of which of another's names exist. It's [bounded, not closed](#timing).

### 3. It can't use what its policy doesn't name

An endpoint outside the policy is refused, and so is one YorvoGate doesn't know, such as a newer Docker's.

### 4. It can't be read one way and run another

What Docker gets is what was checked:

- **Bodies** are decoded with Docker's own types and the same decoder, unknown fields are refused, and what's forwarded is the re-encoded value. Two kinds aren't JSON: an image archive is checked whole before it's forwarded, and an archive copied into one of the scope's own containers is passed on unread.
- **Parameters** are read only from the query, and only those listed for the endpoint go to Docker. Any other is refused, such as a host path (`checkpoint-dir`) or a deletion that reaches other scopes' images (`platforms` on an image delete).
- **Headers** are an allow-list of those Docker reads. An unlisted one isn't forwarded, and a listed one given twice is refused. `Content-Type` is the one YorvoGate sets, never the client's.
- **Form bodies** (`application/x-www-form-urlencoded`, `multipart/*`) are refused, since Docker would read parameters from them over the query.
- **Paths** must be canonical (no dot segments, empty segments or percent-encoding) and carry an API version YorvoGate knows.

### 5. It can't act as another scope

| How a scope proves who it is | What holds |
|---|---|
| **Its token** | Hashed, and compared in constant time with 8 digests: the scope's, and random ones in place of those it doesn't have (all of them when there's no such scope, or its file isn't valid). So a client learns nothing about which scopes exist, how many tokens one has, or where their files are. A token past its `expires` is refused like a wrong one |
| **Its user, beside the token** | On a unix address, the token of a scope with `peer_uids` works only over a connection from one of those users, as the kernel reports the connection's peer |
| **[Its socket](configuration.md#scope-sockets)** | The socket a request comes on is its scope. A request that names another scope is refused |
| **[Its certificate](configuration.md#tls-and-client-certificates)** | From the listener's CA alone, for client authentication, valid now, its one common name the scope's name, and one of the scope's pinned keys when it pins any. TLS 1.3 client authentication signs the handshake, so a certificate can't be relayed by whoever sees or ends the connection, as a token can. A token is refused there |

**What's withdrawn stops working.** A certificate is checked on each request, on a connection kept alive too: one that has expired, is no longer pinned, or whose CA was removed is refused. A scope that's removed or no longer valid, or whose token or certificate was replaced, removed or has expired, loses what it was doing at the next read of the scope files (every 2 seconds), its streams included. A trusted listener's client certificate is held to the same, and must be issued directly by a CA in its `client_ca`.

### Registries and names

**Registries are the operator's.** Docker fetches from a registry for a scope only when the listener lists it ([`pulls.registries`](configuration.md#pulls-scoped-listeners), Docker Hub alone by default), whether the scope pulls from it, looks up an image's manifest on it or searches it. A loopback, link-local or private address is refused unless it's listed. A pull's platform is the host's unless another is listed.

**Names are owned.** Docker names images globally: a scope that retags or loads an image as `postgres:18` would change what every other container that names it runs next. So a scope writes image names (tag, load, delete) only in its own namespaces, and reads none in another's protected namespace (one the listener lists in `protected_images`).

Container, network and volume names are a scope's by its longest prefix. Once a scope's file is valid, no scope with a shorter prefix can create a name under its. Before that, or after its file is removed, the shorter prefix's scope can. What it made then is listed as `taken` in the new scope's [status](configuration.md#scope-status), and that scope's create of those names is refused, so a name made ahead never becomes another's without the operator seeing it. Orchestrators should keep scopes' names from nesting where they can.

## Compared with other gates

A gate that checks a request and then forwards the client's own bytes holds only if it reads them exactly as Docker will. CVE-2024-41110 is Docker's AuthZ plugins failing that. YorvoGate forwards the value it checked ([point 4](#4-it-cant-be-read-one-way-and-run-another)), so it doesn't depend on reading as Docker does. An image archive is the exception: once it's checked, it's forwarded as it came, so YorvoGate must read it as Docker does. That's why it takes only an archive that is certainly a tar, plain, gzip or bzip2, and refuses links and special entries. [How YorvoGate compares](comparison.md) sets this, and the rest, against the other proxies and AuthZ plugins.

## Out of scope

Limits, by subject. None of these is a vulnerability in YorvoGate, and each says what to do about it where something can be done.

### Other ways in, and other software

- **A flaw in Docker, runc or the kernel,** and what runs inside an allowed container.
- **A flaw in BuildKit,** reached through a builder's `buildctl dial-stdio`. It runs rootless and unprivileged, which limits what one can do.
- **Anyone who can reach Docker's socket directly,** or write the configuration or scope files.
- **Anyone who can open a scope's socket:** they are that scope. Keep the `scope_sockets` folder out of clients' reach, and give each client only its own socket.
- **Anyone who can write the [state file](configuration.md#the-state-file).** They can keep names from scopes (deny service), and keep a scope expired, never give a scope more than its own file.
- **A client of a trusted listener reading [scope status](configuration.md#scope-status).** It learns which scopes exist and whether each is in effect. It's root-equivalent anyway; scoped listeners and scope sockets never answer it.

### Credentials and certificates

- **Plaintext.** With `plaintext: i-understand`, a listener's traffic and a scope's token are readable and replayable on the network. Otherwise a TCP listener off loopback needs mTLS. On loopback, whoever runs on the host can reach a TCP listener: give scopes a unix socket or mTLS there too.
- **Revoking a client certificate.** YorvoGate reads no CRL or OCSP. Issue short-lived certificates, and pin them.
  - A scope's is revoked by removing its pin, or the scope. A scope that pins none is any certificate its listener's CA issues with its name, until the CA is removed from `client_ca`, which ends what its certificates had open.
  - A trusted client's is revoked by removing its CA, or its `clients` pin and reloading (`SIGHUP`), which ends what it had open.
- **Whoever holds a CA's key** issues any scope's certificate (any whose keys aren't pinned), or a trusted listener's. Keep the key off the gate's host, use a root for each trust level, and give only that file as `client_ca`. YorvoGate refuses a CA shared between a trusted and a scoped listener, or one that chains up to the other's, and a trusted client's certificate under an intermediate. The system's CAs are never trusted.
- **Peer users, beyond what the kernel says.** `peer_uids` binds a token to the user that called `connect()` on the socket, read once per connection (`SO_PEERCRED`). A connection passed to another process (a file descriptor sent over a socket, or inherited) keeps that user, whoever uses it then. UID 0 can be any user, and can open any socket: listing it binds nothing. A user ID is as distinct as the host's users are, so give each client a user of its own.

### Names on shared networks

- **A bare alias is everyone's.** Compose gives every service its name as an alias (`web`) on each network it joins. So on a shared network `web` is every tenant's `web`, and Docker's DNS answers it with all their addresses. Only names that identify one site are claimed: an alias with a dot (`jane.quire.internal`), and one under a scope's prefix (its container's name, `jane-web-1`), which only that scope may take, as an alias or as a container's hostname. **Route traffic on a shared network by a claimed name, never by a bare service name.** An alias of a container ID's form (a label of 12 or 64 hex digits) is refused: Docker gives each container its short ID as a name, and such an alias would answer for another's.
- **A dotted name Docker splits.** When the whole name isn't on any of the asking container's networks, Docker's DNS tries it as `<name>.<network>`, from the right: `a.b.c` on network `d`, then `a.b` on `c.d`, then `a` on `b.c.d`. The whole name is tried first, on every network the container is on, and the first match is the answer. A scope's own networks are named under its prefixes, so a split can only reach the scope's own containers. **Don't name a shared network after the end of a claimed name** (no network `quire.internal` while `jane.quire.internal` is claimed), or a bare `jane` there answers for it.
- **On its own networks, a scope decides every DNS name:** its containers' names, aliases and hostnames. A container that resolves other scopes' names (a front door, a reverse proxy) must reach scopes only through shared networks, never by joining a scope's own.
- **What a running container has on its networks once its scope loses it.** It's checked when the scope starts the container, not while it runs: YorvoGate doesn't stop or disconnect it. With a restart policy, Docker also starts it again itself, without asking YorvoGate, when its process ends (a scope can end it) or when Docker restarts. Stopping it by request, removing or recreating it, or disconnecting it through a trusted listener ends it. The scope's status lists it ([`withdrawn`](configuration.md#scope-status)).
- **A network replaced between two lookups.** Between that check and Docker's own lookup, a network that a container has only by name (before its first start) can be removed and made again by another scope. Both must fall in those milliseconds.

### The network, registries and egress

- **Egress, unless a scope is egress-free.** A scope's containers reach whatever their networks reach. With [`egress: none`](configuration.md#egress), every network its containers and builders join must be internal. They then reach only those networks: the scope's own and the shared internal ones it names, which may hold other scopes' containers and the orchestrator's proxy. Its requests that Docker carries out still reach out: pulls, distribution inspections and searches go to the listener's registries, carrying names the scope chooses (Low: a few bytes per request, to registries the operator listed).
- **What Docker doesn't fetch.** A scope's builder fetches its `FROM` images over its own container's network (`FROM 10.0.0.5:5000/x`, the cloud's metadata address), and so can any of its containers. Restrict that with `egress: none`, a proxy's allowlist, and the host's firewall.
- **A listed registry is trusted with every scope's images.** On Docker's containerd image store, a pulled image is made of the blobs its manifest names, and Docker doesn't fetch a blob it already has. A registry that serves a manifest naming blobs the puller can't read gives the puller those blobs, which may be another scope's layers. Docker Hub and ghcr.io refuse such manifests. A listed registry also decides where Docker fetches blobs from (it may redirect it anywhere), and is trusted whatever its name resolves to: YorvoGate doesn't resolve names.
- **A shared name moves when any scope pulls it.** A pull of `postgres:18` gives every scope the newest `postgres:18`, as on any shared host. Only its registry and platform are checked.
- **Which address ranges are in use.** When a scope with `subnets` asks for a network on one that overlaps another network of the host's, Docker's own error says so, and YorvoGate passes it on. The scope learns that the range is taken, not by whom. It can ask only about its own `subnets`; a scope without them can't name one.

### What a scope can learn

- **The host, from its own containers.** A scope's `/info` and `/version` leave out other scopes' activity (the counts are its own), the host's name, Docker's configuration (root, proxies, registries, labels, plugins and runtimes beyond its own) and the versions of containerd, runc and docker-init. The kernel's version, the CPUs and the memory are left out too, but a container reads those from the kernel (`uname -r`, `/proc`): leaving them out only spares a scope learning them through the API.
- **What Docker's own errors say.** An error of Docker's reaches the scope as Docker wrote it, and can name another's object: the ID of a container that took a name between YorvoGate's check and Docker's, for one.

### Timing

Docker takes longer to look up an object that exists than to say it doesn't, so a scope could time refusals to tell which of another's names exist. YorvoGate bounds that, and doesn't close it:

- **The bound.** A refusal is held as long as the slowest of the endpoint's last 256 lookups that found an object, at most 250 ms. A lookup slower than all of those still shows, about once in 257, so confirming a guessed name takes thousands of requests.
- **A large object shows sooner.** A scope has one request at a time that holds an object over 64 KiB ([resource use](#resource-use)). One that keeps that turn busy has a request for another scope's object described in over 64 KiB wait, and refused with `scope.large-entry`, where a name that isn't there is answered at once. That tells it that the guessed name exists and is that large, and nothing else.
- **A slow Docker.** Where Docker is slower than 250 ms, the bound doesn't hold. The gate's debug log says when.
- **A side effect.** A scope whose requests are slow lengthens every scope's refusals on that endpoint, never what's allowed.

### Resource use

How many containers a scope creates and how much it pulls isn't bounded. YorvoGate's own resources are:

| What | Bound |
|---|---|
| An image load, the one request whose body YorvoGate keeps and reads | Its disk, its turns, what its archive decompresses to, how many entries it has and how slowly it may come, across every scope. The archives are kept in a folder on disk, [the image spool](configuration.md#the-image-spool), while they're checked. Scopes acting together can still keep the spool full: each may hold up to half of it for as long as it uploads 1 MiB a minute |
| What a scope holds at once | Its requests in flight, streams and slow uploads included, and its connections ([limits](configuration.md#limits)) |
| Every scoped listener's connections together | 4096 by default. Trusted and admin listeners keep answering at that bound |
| A list (containers, networks, volumes, images) | Read from Docker one entry at a time and passed on as the client reads it, so the gate holds an entry of it, not the list |
| An answer YorvoGate changes (a network's or an image's inspection, an image's history, `/info`) | Held whole, up to 16 MiB |
| Entries and answers over 64 KiB | A scope holds one at once, however many it asks for and doesn't read (`scope.large-entry`). So it has one decision at once that holds an object over 64 KiB |
| An image whose entry is over 1 MiB | [Left out of the list](configuration.md#an-image-too-large-to-list), so one can't fail every scope's |

**How much memory one scope can take.** Measured with 60 requests of one scope at once:

| What it does | The gate holds |
|---|---|
| Lists it doesn't read, entries of 12 MiB (the largest a scope can have Docker make with the default `body_limit`) | 21 MiB |
| Lists it doesn't read, images of 1 MiB | 14 MiB |
| Lists it doesn't read, entries just under 64 KiB | 11 MiB, up to about 50 MiB for some seconds on a busy machine, until the connections' buffers are full |
| Inspections it doesn't read, of a 12 MiB network | 35 MiB |
| A history it doesn't read, of 15 MiB | 40 MiB, and 72 MiB for a moment |
| Decisions on 12 MiB objects | Up to 155 MiB for a moment, and up to 211 MiB where an egress-free scope's container and its network were both that large |
| Creates with bodies of 1 MiB | **346 MiB,** the most |

What requests themselves send is bounded by `body_limit` and `limits.requests` alone, so lower those where the container has less memory. This is for each scope that does it, so it adds up: size the container's memory for how many scopes you don't trust.

**Three bounds have limits of their own:**

- **A list fails when an entry of it is over 32 MiB.** So the body that creates a container, a network or a volume is at most 4 MiB, whatever `body_limit` says: Docker writes a label in up to six times its bytes, which makes an entry of at most 30 MiB, its image's labels included. Docker writes some mounts in more than six times their bytes, and a container with hundreds of thousands of them wasn't tried, so leave `body_limit` at its default (1 MiB) unless you need more. If a scope did make such an object, it would fail that scope's lists, `/info` and prunes. It would fail another's too, where owner labels have different keys and it carries both, and the operator's [scope status](configuration.md#scope-status) where that lists what's `taken`.
- **Before a connection authenticates, it's no scope's.** On a token listener, connections that never send a credential share the listener's 256 slots for connections not yet authenticated. Each is held at most 10 seconds without its request's headers, and once its request is refused, about 3 more for a body that doesn't come. So a flood of them holds back new connections, never a scope's open ones. A scope reconnecting as fast as it can is such a flood too, even refused. mTLS narrows that to the handshake, and scope sockets have none of it. A per-source connection rate isn't bounded.
  - Measured with 1,000 clients reopening every 100 ms (about 3,600 refused connections a second), another scope's p99 (the time that 99 of 100 requests stay under) for a container list over new connections went from about 50 to 70–75 ms (Docker Desktop, `test/load`). With the clients waiting the `Retry-After` they're given, it went from about 1.7 to 7–8 ms on CI's runner.
- **Once enough scopes are at their limits,** the process's bound on every scoped listener's connections together applies to every scope. Set it, and the per-scope limits, from the host's file descriptors and the number of scopes.

### Logs and disk

- **Disk, through containers' logs.** A container's `json-file` or `local` log without `max-size` grows on Docker's disk as the container writes, as its writable layer does. A non-blocking log's buffer, in Docker's memory, is bounded (`max_log_buffer`).
- **The size of YorvoGate's log.** Each `allowed` line is bounded in size, but not how many there are: a scope writes one for each request it's allowed. Rotate the log, or ship it. `refused` lines are bounded in number too, so under a flood a refusal may be missing from the log. The metrics count every one.
- **A secret a client puts in a name.** A refusal, in the answer and in the log, writes the names a request gives (of images, containers, networks and volumes, aliases, hostnames, drivers), and mount paths, since a client can't be told what to change without them. A login in an image's name is left out; anything else in a name isn't recognized as a secret. Other values (environment, commands, labels, options) aren't written.

### Removal at expiry, and shared labels

- **A wrong `expires` in a scope file, on a listener with `expiry_removal`.** At that time YorvoGate removes the scope's containers, networks and volumes, never more than the scope could have removed itself. Removal is the one thing YorvoGate does to Docker unasked. It's off unless a listener turns it on. Give it only to listeners whose scopes are short-lived (agents), never to long-lived sites'. A host clock set forward moves every expiry earlier.
- **Objects that two scopes' owner labels mark,** only where scopes' owner labels have different keys. They're [no scope's own](configuration.md#an-object-two-scopes-labels-mark), but two scopes together can make such objects that keep a third's prunes refused until the operator removes them. And a prune is checked just before it's sent: an object marked as another scope's in between, by whoever can write to Docker past the scope's listener, or by a scope's file becoming valid then, may still be pruned.

## Setting it up so it holds

- **Make YorvoGate the only way to Docker** for scoped clients. Keep them out of the `docker` group, and give them no other route to Docker's socket.
- **Let only the owner write the configuration and scope files.** YorvoGate refuses a scope file others can write, and links.
- **Use long random tokens,** 32 bytes or more, and keep only the SHA-256 in the scope file. Or use [scope sockets](configuration.md#scope-sockets), which need no token.
- **Set a [`state_file`](configuration.md#the-state-file),** and write each scope file by renaming a complete file over the old one. A scope file caught half-written then keeps its names, across restarts too.
- **Keep `api.max` at what YorvoGate knows.** YorvoGate tells clients the API version it serves, never a newer Docker's. So the Docker CLI, Compose and buildx keep working when Docker is upgraded first, but a newer Docker's new endpoints and fields stay closed until YorvoGate supports them.
- **Run a [certified Docker Engine](../SUPPORT.md#docker-engine),** and keep it, runc and the kernel updated.
- **Watch it:** alert on [`/readyz` and the refusal metrics](configuration.md#monitoring).
