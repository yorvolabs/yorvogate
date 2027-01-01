# YorvoGate's documentation

## Find your page

| You want to | Read |
|---|---|
| Try it on your laptop | [Quick start](../README.md#quick-start) |
| Install it on a server | [Installation](installation.md) |
| Give an AI agent Docker | [An AI agent's Docker socket](agents.md) |
| Look up a setting | [Configuration](configuration.md) |
| Understand a refusal | [Troubleshooting](troubleshooting.md), then [reason codes](configuration.md#reason-codes) |
| Update to a new version | [Upgrading](upgrading.md) |
| Know what it protects against | [Threat model](threat-model.md) |
| Choose between it and another tool | [Comparison](comparison.md) |
| Know what it costs | [Performance](performance.md) |
| Know what stays the same in 1.x | [Compatibility](compatibility.md) |

## The words used here

| Word | Meaning |
|---|---|
| **Listener** | An address or a folder of sockets YorvoGate listens on. Each has a mode: trusted or scoped |
| **Trusted listener** | For a client you'd trust with the machine. YorvoGate checks which endpoints it calls, not what's in its requests |
| **Scoped listener** | For clients you don't trust. Every request is one scope's, and is checked in full |
| **Scope** | What one client may reach. One JSON file, named after it: `jane.json` is the scope `jane` |
| **Scope socket** | A unix socket that belongs to one scope. Whoever can open it is that scope |
| **Owner label** | The Docker label that marks an object as a scope's. With Compose's project label, Compose sets it by itself |
| **Prefix** | What the names of a scope's containers, networks and volumes must start with: `jane-` |
| **Image namespace** | Where a scope may tag, load and delete images: `registry.example.com/tenants/jane/` |
| **Protected namespace** | Image names that the listener lists in `protected_images`. A scope may use only those in its own `images` |
| **Claims** | A scope's owner label, prefixes, image namespaces and builders. No other scope can have them |
| **Builder** | A rootless BuildKit container that builds images for one scope |
| **Reason code** | The stable name of a refusal's cause, for programs: `policy.capability` |
| **Image spool** | A folder on disk where a scope's image archive is kept while it's checked |
| **Ask** | A request that waits for a person's approval |

## Three things to know first

1. **An object is a scope's by its label.** What a scope creates must carry its owner label, and have a name that starts with one of its prefixes. Compose does both for a project of the scope's name.
2. **What isn't allowed is refused.** That includes fields and endpoints YorvoGate doesn't know, and a configuration with a key it doesn't know.
3. **YorvoGate must be the client's only way to Docker.** A client in the `docker` group, or with Docker's own socket, goes around it.
