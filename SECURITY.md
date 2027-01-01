# Security policy

YorvoGate stands between its clients and root on the machine, so we treat reports about it with priority.

## Reporting a vulnerability

**Please do not report security vulnerabilities through public GitHub issues, discussions or pull requests.**

Report them privately through GitHub instead:

1. Go to the [Security tab](https://github.com/yorvolabs/yorvogate/security) of this repository.
2. Click **Report a vulnerability**.
3. Describe the issue. Include as much of the following as you can:
   - the version (`yorvogate version`) or commit, and Docker's version;
   - the listener's mode and the relevant part of the configuration or scope;
   - the request (method, path, body) that gets through, or steps to reproduce;
   - the impact: what a client reaches that its policy should have refused.

Only the maintainers can see your report.

If you can't use GitHub, email [security@yorvolabs.com](mailto:security@yorvolabs.com) with the same details instead.

## What happens next

- We acknowledge your report within **3 working days**.
- We confirm or rule out the issue, and keep you updated while we work on a fix.
- We aim to release a fix within **90 days** of the report, much sooner for anything that gets a scoped client to the host or to another scope.
- Once a fix is released, we publish a security advisory with a CVE ID, and credit you unless you prefer to stay anonymous.

## Good-faith research

We don't take legal action against you, or ask anyone else to, for security research that follows these rules:

- Report what you find to us privately first.
- Test on your own installation. On yorvolabs.com and quirecms.com, use only your own accounts and data.
- Access only what you need to show the problem. Don't keep, change or share other people's data.
- Don't degrade the service: no denial-of-service, spam or social engineering.
- Give us reasonable time to fix the issue before you publish, normally 90 days. We'll agree a date with you.

If you're not sure whether something is covered, ask us at [security@yorvolabs.com](mailto:security@yorvolabs.com) before you test.

## Supported versions

The latest minor version receives security fixes, and the previous minor of 1.x receives them for six months after its successor is released. A minor that its notes name a long-term support release receives security fixes, and certification of new Docker Engine majors, for 24 months after its release.

0.5 reaches its end of life on **2 March 2027**, and gets no release after that. Until then a security fix goes into 1.0 first, and may not be brought to 0.5: update to 1.0. Versions before 0.5 get no fixes.

A security fix never requires a change to your configuration or scope files: every 1.x reads 1.0's ([compatibility](docs/compatibility.md)). A fix may refuse a request that an earlier release allowed, in a patch release too, when the request reaches beyond its scope. Its notes say so, in a `Breaking (security)` entry with the reason code.

Releases are signed: check the signature names the version you install (see the [install guide](docs/installation.md#1-check-the-signature)).

## Scope

What YorvoGate is meant to hold, and what it isn't, is in [docs/threat-model.md](docs/threat-model.md): a way through a scoped listener's policy is a vulnerability; what a trusted listener allows is its configuration.

Run YorvoGate on a Docker Engine major it's certified for ([SUPPORT.md](SUPPORT.md#docker-engine)): its review and tests cover those only. Vulnerabilities in Docker, runc or the kernel should be reported to those projects. If you're not sure where an issue belongs, report it here and we'll help route it.
