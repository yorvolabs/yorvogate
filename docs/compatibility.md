# Compatibility

From 1.0, what YorvoGate reads, gives and answers holds for every 1.x release. You can update within 1.x, and roll back within it, without changing your files, your scripts or what you match on. A change that can't keep this is a 2.0.

## What every 1.x keeps

1. **The configuration and the scope files.** A configuration (`version: 1`) and a scope file (`"version": 1`) that 1.0 reads, every 1.x reads, with the same meaning. A 1.x may add optional fields. It never removes a field or a value, makes a field required, or changes what one means.
   - A field that will go in 2.0 is deprecated first. It keeps working until 2.0, and `yorvogate check` and the log of each load name it. No field is deprecated in 1.0.
   - Both files stay closed. A field a build doesn't know is refused, naming the field, so a file that uses a field a later 1.x added is refused by an earlier one. That refusal is the point: a file is never half-understood.
   - A field left out means what 1.0 takes it to mean. For example, a unix socket with no `socket_group` is mode `0660`, its group the one a new file in its folder gets: YorvoGate's own, or the folder's where the folder is set-group-ID.
   - A group in a trusted listener's `allow` (`containers: write`) covers the endpoints Docker has in it, those Docker adds later included. A new endpoint joins a group only in a minor release, whose notes name it.
   - A new format version (a configuration version 2) can come in a 1.x only beside version 1, which every 1.x still reads.
2. **The state file.** Its format is version 2 for all of 1.x. A later 1.x may add fields to it, and only fields that keep more out of other scopes' reach. Every 1.x reads a state file any 1.x wrote: it keeps the claims it knows, writes the fields it doesn't know back as they were, and names them once in the log ([the state file](configuration.md#the-state-file)). So a rollback and a return lose nothing.
3. **What YorvoGate gives:**
   - scope status, refusals, the log, `/readyz`, `yorvogate version --json`, an ask and a webhook's post, as their [schemas](../schemas) describe;
   - all of them only gain optional fields and values of open lists;
   - nothing is removed, renamed, given another type or made required;
   - no value is added to a closed list (`x-list: closed`).
4. **The endpoints that are YorvoGate's own.** The admin listener's (`/metrics`, `/healthz`, `/readyz`, `/approvals`) answer the same users with the same statuses and content types, and a webhook's post has the same headers and signature. The scope status, `GET /_yorvogate/v1/scopes/<name>` with `listener`, `sha256`, `absent` and `phase` ([scope status](configuration.md#scope-status)), answers what 1.0 answers, an unknown parameter included (400).
5. **Reason codes.** Every code 1.0 has is in every 1.x, with the same meaning and the same HTTP statuses. Codes may be added. A cause never moves to another code. A refusal's message, the text after `yorvogate:`, is for people and may change: match on the code.
6. **The command line.** Its commands, `approvals`' subcommands and flags keep their meaning, type and default. Each flag is taken as `-name` and as `--name`. The exit codes stay too: 0 for success, 1 for a check, serve or approval that failed, and 2 for a usage error, found before any file is read: an unknown command or flag, a flag the command doesn't take, or an argument too many or too few. More may be added.
7. **Metrics.** Their names, types and label names stay. Label values of open sets may grow.
8. **Docker.** `api.max` only rises. `api.min` rises only in a minor, announced in the notes of the minor before, or when Docker itself stops serving it. A certified Docker Engine major is dropped only in a minor, once Docker no longer fixes its security issues ([SUPPORT.md](../SUPPORT.md#docker-engine)).

## Security comes first

A request that a 1.x allows, but that reaches beyond its scope, may be refused in any release, a patch release included. That covers an escape, a read or a write of another scope's objects, or a body field that gives power over the host. It also covers a request that a newer certified Docker gives a new, more powerful meaning.

- Such a fix refuses requests. It never refuses a configuration or scope file that 1.0 reads: when a field of a scope file grants too much, the requests that use it are refused, and the file still loads.
- Its notes say so in a `Breaking (security)` entry, with the reason code, what to change, and the advisory once it's public.
- A fix that allows what was wrongly refused is an ordinary fix.

## What isn't covered

- a refusal's message, and the log's free text beyond its schema;
- metrics' help text;
- performance;
- behavior on a Docker Engine major that isn't certified;
- what the documentation calls undefined;
- the Go packages, since the module is a program, not a library;
- the test suites.

## How it's held

[`test/contract/1.0`](../test/contract/1.0) is what 1.0 promises:
- its schemas;
- its reason codes with their HTTP statuses, its metrics and its command line;
- what its own endpoints answer, and to whom, and how a webhook's post is signed;
- every setting of the configuration and of a scope file: what it is when it's left out, or written empty, and its bounds (a 1.x may take more, never less);
- what a trusted listener's `allow` covers;
- files it reads, Quire Server's configuration among them;
- what it decides on the [differential suite](../test/differential/README.md)'s requests, kept byte for byte.

Tests fail when a 1.x takes away from any of them, and when YorvoGate has a code, metric, setting, command or endpoint that is neither there nor in [`unfrozen.txt`](../test/contract/unfrozen.txt), which says why.

The folder is frozen at 1.0.0. Until then, a release candidate may still change it: its release prints what changed since the candidate before, and 1.0.0 must have exactly what its last candidate had. From 1.0.0 on, CI checks that the folder stays as the `v1.0.0` tag has it. The one exception is `security-exceptions.txt`, which gains a row for each `Breaking (security)` entry of the changelog. A later release that adds something keeps it in a folder of its own, `test/contract/<version>`, held to its own tag the same way.

## How long a release gets fixes

See [SECURITY.md](../SECURITY.md#supported-versions).
