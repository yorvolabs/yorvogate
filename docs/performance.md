# Performance

What YorvoGate adds to a request's time, how much memory it takes to list a large host's images, and how its cost grows with the number of scopes. Every number here comes from the benchmark in [`test/bench`](../test/bench/README.md), which anyone can run. It's re-run for each release.

## How it's measured

- **The machine** is CI's: GitHub's `ubuntu-26.04` runner, with the pinned Docker Engine on the containerd image store. Each run records the CPU model, the number of CPUs, the memory, the kernel and Docker's version beside its numbers, because the runner pool mixes CPU models. The machine line above each table says which one these came from.
- **Nothing crosses a network.** The client, YorvoGate and Docker are on one machine, over unix sockets or loopback TCP. A real deployment adds its own network time, the same with or without the gate.
- **Through YorvoGate, and straight to Docker, in the same run.** Each request is sent three ways in turn: through a scope's own socket, through a token listener, and straight to Docker's socket. The order rotates with each sample, so the machine's noise falls on each alike. A row's "added" is the gate's p50 minus Docker's, and "× Docker's" is the gate's p50 over Docker's.
- **Gate and Docker do the same work.** A scope's container list goes through the gate unfiltered, and the gate adds the scope's filter. The direct request gives Docker the same filter itself. A scope's image list isn't filtered on either side: the gate can't give Docker a filter, since a scope also sees the images in no protected namespace (such as `alpine`), so Docker builds its whole list either way. The image list's row is what the gate adds to that; on a host of many images, Docker's own list is most of a scope's wait.
- **The gate runs as in a small container:** with `GOMEMLIMIT=200MiB`, as [the image spool](configuration.md#the-image-spool) advises under a 256 MiB memory limit, with the per-scope [limits](configuration.md#limits) at their defaults, and with the policy of a site's containers that Quire Server uses (capabilities, no-new-privileges, ulimits, memory and pids), so a create is checked field by field.

## Results

The tables below are `results.md` from a full CI run of 2026-12-14 on commit e018b25 (0.5.2-rc.1), on GitHub's `ubuntu-26.04` runner with Docker Engine 29.10.0 on the containerd image store. 0.5.2 is the same gate code: after that commit, only documentation changed. 1.0.0-rc.1 has the same request path: since 0.5.2, it changed only how the configuration and the state file are read. 1.0.0-rc.2 changes the request path, and these tables aren't measured on it. The run includes what 0.5.2 changed in how lists are read and objects are looked up. That night's scheduled run on the same commit, on a slower CPU (AMD EPYC 7763), gave the same ratios to Docker's time within 0.05, except the image loads', which follow the disk. The regression gate's [`baseline.json`](../test/bench/baseline.json) is unchanged: the medians of three full CI runs of 2026-11-22, on Docker Engine 29.10.0, on three CPU models.

Measured 2026-12-14 (full run) on AMD EPYC 9V74 80-Core Processor, 4 CPUs, 15983 MiB; Linux 7.0.0-1020-azure; Docker 29.10.0 (API 1.57, overlayfs, containerd); go1.27.5; YorvoGate dev (e018b25e7b85).

### A. Latency, through YorvoGate and straight to Docker

| Request | Listener | Samples | Docker p50 / p99 | Through YorvoGate p50 / p99 | Added (p50) | × Docker's | Gated |
|---|---|---|---|---|---|---|---|
| `GET /_ping` | socket | 2000 | 138 µs / 207 µs | 307 µs / 635 µs | 170 µs | 2.23 | yes |
| `GET /_ping` | token | 2000 | 138 µs / 207 µs | 344 µs / 641 µs | 207 µs | 2.50 | yes |
| `GET /containers/json` | socket | 2000 | 40.82 ms / 45.47 ms | 41.73 ms / 47.05 ms | 907 µs | 1.02 | no |
| `GET /containers/json` | token | 2000 | 40.82 ms / 45.47 ms | 41.82 ms / 47.01 ms | 997 µs | 1.02 | no |
| `GET /containers/{id}/json` | socket | 2000 | 205 µs / 349 µs | 659 µs / 1.13 ms | 454 µs | 3.22 | yes |
| `GET /containers/{id}/json` | token | 2000 | 205 µs / 349 µs | 697 µs / 1.10 ms | 493 µs | 3.41 | yes |
| `POST /containers/create` | socket | 500 | 24.68 ms / 193.52 ms | 48.58 ms / 284.68 ms | 23.90 ms | 1.97 | yes |
| `POST /containers/create` | token | 500 | 24.68 ms / 193.52 ms | 48.62 ms / 293.47 ms | 23.94 ms | 1.97 | yes |
| `POST /containers/{id}/start` | socket | 500 | 107.99 ms / 388.18 ms | 108.77 ms / 430.23 ms | 776 µs | 1.01 | no |
| `POST /containers/{id}/start` | token | 500 | 107.99 ms / 388.18 ms | 108.57 ms / 365.01 ms | 576 µs | 1.01 | no |
| `exec: create, start, read` | socket | 300 | 44.63 ms / 55.69 ms | 46.61 ms / 49.93 ms | 1.98 ms | 1.04 | no |
| `exec: create, start, read` | token | 300 | 44.63 ms / 55.69 ms | 46.77 ms / 50.89 ms | 2.14 ms | 1.05 | no |
| `POST /images/load (1 GiB)` | socket | 5 | 8.02 s / 8.62 s | 10.94 s / 11.41 s | 2.93 s | 1.37 | no |
| `POST /images/load (1 GiB)` | token | 5 | 8.02 s / 8.62 s | 11.45 s / 11.95 s | 3.43 s | 1.43 | no |
| `GET /images/json` | socket | 20 | 16.17 s / 16.67 s | 16.20 s / 17.14 s | 30.87 ms | 1.00 | no |
| `GET /images/json` | token | 20 | 16.17 s / 16.67 s | 16.18 s / 16.74 s | 8.45 ms | 1.00 | no |

### B. Memory, 10 concurrent image lists on a host of 10000 images

10 scopes of 10 images each, 10 lists at once (1 per scope), 10 times. Docker loaded the 10000 images in 743 s.

| | Idle | Peak |
|---|---|---|
| Resident memory (VmRSS, VmHWM) | 17 MiB | 34 MiB |
| Go heap (`go_memstats_heap_alloc_bytes`) | 2.5 MiB | 7.6 MiB |

A list under that load: p50 93.03 s, p99 94.39 s.

### C. Scaling with scopes

| Scopes per listener | `check` | `serve`, every listener open | Refused request, token listener p50 / p99 | Refused request, scope socket p50 / p99 | Memory once up |
|---|---|---|---|---|---|
| 1 | 5.14 ms | 91.86 ms | 175 µs / 562 µs | 144 µs / 384 µs | 16 MiB |
| 100 | 10.47 ms | 93.81 ms | 187 µs / 694 µs | 158 µs / 798 µs | 23 MiB |
| 1000 | 51.52 ms | 244.57 ms | 193 µs / 726 µs | 160 µs / 507 µs | 42 MiB |
| 4000 | 187.96 ms | 480.70 ms | 191 µs / 457 µs | 153 µs / 367 µs | 97 MiB |
| 10000 | 495.12 ms | 1.19 s | 189 µs / 600 µs | 150 µs / 462 µs | 191 MiB |

At 10000 scopes, a changed scope file was in effect 3.08 s after it was written (scope status, asked with its SHA-256).

## What the numbers say

- **Most requests cost Docker's time, not the gate's.** A container list, a start and an exec are within 5% of Docker's own time: Docker's work hides the gate's check. On a host of 10,000 images, a scope's image list takes about 16.2 s through the gate and straight to Docker alike; nearly all of it is Docker building its whole list.
- **The quick requests show the gate most.** `_ping` and a container inspect take Docker about 138 µs and 205 µs, and the gate adds 170 to 490 µs to them: 2.2 to 3.4 × Docker's time, but still under a millisecond.
- **A create costs the most: the gate adds about 24 ms to it, for 2 × Docker's time.** Before Docker gets a create, the gate looks up what its body names, one call to Docker after another:
  - **the image,** by an image inspect. This is most of the added time. On the containerd image store, Docker works out an image's sizes for every inspect, which takes much longer than the other lookups. On one test machine the inspect took 370 ms of the 406 ms the gate added, against about 25 ms for each of the others.
  - **the container's name,** so a scope can't take one already in use;
  - **the networks and volumes** it would attach.

  The image lookup is the security check, and it can't be left out. Docker accepts an image ID prefix as short as four characters, so the gate resolves every image reference to its ID, refuses an image without a name the scope may use, and pins the create to that ID. There's no cheaper call: an image list filtered to one reference costs Docker about as much as the inspect. What a create costs through the gate therefore follows what an image inspect costs the host's Docker.

  For a site that's recreated a few times a day, the extra time is lost in the start that follows (a start is 109 ms here). A Compose project that creates many containers at once waits that long for each.
- **An image load waits for the disk.** The gate keeps a scope's archive in [the image spool](configuration.md#the-image-spool) and checks it whole before Docker gets any of it, so a 1 GiB load took 3.4 s longer through a token listener and 2.9 s longer through a scope's socket in this run (1.43 and 1.37 × Docker's time, 5 loads each): the disk's time to write the archive and read it again. It follows the disk: on CI's runners it ranged from 0.08 s to 3.4 s.
- **Memory follows the scopes' lists, not the host's.** With 10 image lists at once on a host of 10,000 images, the gate peaked at 34 MiB of resident memory (7.6 MiB of heap), from 17 MiB idle. It reads Docker's list one image at a time and passes on only the scope's.
- **The number of scopes barely moves a request.** A refused request takes 0.18 ms at 1 scope and 0.19 ms at 10,000, on a token listener (0.14 and 0.15 ms on a scope's socket). Loading the scopes is what grows: `check` takes 495 ms at 10,000 scopes, `serve` is ready in 1.2 s, and a changed scope file is in effect 3.1 s after it's written, the 2-second scan included.

## The regression gate

Every pull request runs the quick run, which leaves out B and the image requests, and samples less. It fails when a figure is past its threshold twice in a row, since a figure past it once is measured again. The night's full run is reported, never gated.

- **The overhead ratios** (A) are compared with [`test/bench/baseline.json`](../test/bench/baseline.json), the medians of three CI runs. A ratio more than 1.5 × its baseline's fails. A ratio is only gated where the gate is a visible share of the request's time: in the baseline, what the gate adds is at least 20% of Docker's p50. Where Docker's own work hides the gate (so far: a container list, a start, an exec), even a doubled check would sit inside the noise, so those rows are reported but not gated. A create is gated: the gate nearly doubles it, looking up the image, network and volume the body names. The table's last column says which rows are gated.
- **Scaling** (C) is held to fixed bounds, never to a baseline. A refused request's p50 at 10,000 scopes must be at most 1.5 × its p50 at 1 scope, on each listener. From 1,000 scopes to 10,000, `check` and `serve` may grow at most 1.5 × linearly (15 times as long). `check` at 10,000 scopes must take at most 30 seconds.
- **Only p50 is gated.** A regression in the tail (p99, the maximum) shows in the nightly full run's numbers, not as a failed pull request.
- **What the gate catches,** shown by breaking the gate on purpose: a 2 ms wait in every decision (the `_ping` and inspect ratios went from about 2–3 × Docker's time to 6 ×); a scope found by scanning them all (`check` grew 36 times from 1,000 scopes to 10,000, where it grows about 7.5 times); every pair of scopes compared (29 times). **What it doesn't:** a cost per request that grows by less than about half a request's time at 10,000 scopes. A scan of 10,000 scopes on every request adds about 0.15 ms, within the runner's noise; it's caught only where `check` does the same scan.

A change that's meant to move a gated figure updates `baseline.json` in the same pull request, from three CI runs' `bench` artifacts, and says why.
