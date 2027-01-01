# Upgrading

Within 1.x you can update, and roll back, without changing your files or scripts ([compatibility](compatibility.md)). Coming from 0.x, read the steps for your version first: 1.0 refuses some things that earlier versions took.

## Before every update

1. **Read the release's notes** in the [changelog](../CHANGELOG.md), its "Breaking" entries first.
2. **Check your files with the new version, while the old one runs.** It starts nothing and changes no policy. It names each file it refuses, and with `--docker` each container that wouldn't start again because of its networks.
3. **Update,** then look at the log and try one request.

## Update the image

As the [install guide](installation.md) set it up. Get the new version's `digest` with [step 1](installation.md#1-check-the-signature) of the guide, in the folder of your `compose.yaml`. Then, in the same shell:

```bash
printf 'YORVOGATE_DIGEST=%s\nDOCKER_GID=%s\n' "$digest" "$(stat -c %g /var/run/docker.sock)" > .env
sudo docker compose run --rm yorvogate check --docker --config /etc/yorvogate/yorvogate.yaml
```

Go on only if it ends without an error, and read its warnings first: a container that won't start again is a warning, not an error. Until you go on, the old version keeps running. To stay on it, put its digest back in `.env`.

```bash
sudo docker compose up -d
```

## Update the binary

Download and check the new archive as in [the install guide](installation.md#the-binary-instead-of-the-image), but leave out its last line (`&& sudo install …`). Run the new binary's check from the download folder first:

```bash
sudo ./yorvogate check --docker --config /etc/yorvogate/yorvogate.yaml
```

If it ends without an error, and its warnings are fine:

```bash
sudo install -m 0755 yorvogate /usr/local/bin/yorvogate
sudo systemctl restart yorvogate
```

## What clients notice

- Their streams end: `attach`, `exec` and followed logs. Requests in flight get a few seconds to finish ([stopping](configuration.md#stopping)).
- Their containers keep running. Those are Docker's, not YorvoGate's.
- A client in a container that mounts one socket must be restarted, because YorvoGate makes its sockets anew ([agents](agents.md#an-agent-in-a-container)).

## From 0.5

1. **List your approvers** in `admin.approver_uids`, if you use `approvable`. Without it, only root may approve.
2. **Run the new `yorvogate check --docker`.** It names what's refused at load, and each container that won't start again because of its networks.
3. **Use at least 12 digits** where a script shortens an object's ID, and run every builder as a numeric user.
4. **Stop slow containers yourself** before their scope expires, if it's removed at its expiry and they need over 10 seconds to end.
5. **From 0.5.3 or earlier:** if a scope's networks name their subnet and its file has no `subnets`, add them there.

[1.0.0's notes](../CHANGELOG.md#100---2027-01-02) have every change. 0.5 gets no release after 2 March 2027 ([supported versions](../SECURITY.md#supported-versions)).

## From earlier versions

Go straight to the current version, and read these too, the oldest first:

| From | Also read | Most important |
|---|---|---|
| 0.4 | [0.5.0's notes](https://github.com/yorvolabs/yorvogate/releases/tag/v0.5.0) | Add `"version": 1` to every scope file |
| 0.3 | The above, and [0.4.0's notes](../CHANGELOG.md#040---2026-11-24) | Add `version: 1` to the configuration |
| 0.2 | The above, and [0.3.0's notes](../CHANGELOG.md#030---2026-11-12) | A TCP listener off loopback needs mTLS, and pulls reach only the registries you list |
| 0.1 | The above, and [migrating from 0.1.0](configuration.md#migrating-from-010) | Replace a scope file's `containers` with `builders` |

Each [security advisory](https://github.com/yorvolabs/yorvogate/security/advisories) says which versions it affects.
