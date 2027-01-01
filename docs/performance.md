# Performance

What YorvoGate adds to a request's time, how much memory it takes to list a large host's images, and how its cost grows with the number of scopes. Every number here comes from the benchmark in [`test/bench`](../test/bench/README.md), which anyone can run. It's re-run for each release.

**In short, for 1.0.0:**

| | Through YorvoGate |
|---|---|
| Listing, starting, exec | Within 6% of Docker's own time |
| A ping, an inspect | 0.24 to 0.68 ms more |
| Creating a container | About 29 ms more, 1.8 × Docker's time. It follows how long the host's Docker takes to inspect an image |
| Loading a 1 GiB image | About 2.3 s more, 1.24 × Docker's time |
| Memory | 17 MiB idle, 25 MiB with 10 lists of 10,000 images at once |
| 10,000 scopes instead of 1 | A refusal takes the same 0.2 ms. The start takes 1.4 s, and memory goes from 17 to 188 MiB |

[What the numbers say](#what-the-numbers-say) explains them.

## How it's measured

- **The machine** is CI's: GitHub's `ubuntu-26.04` runner, with the pinned Docker Engine on the containerd image store. Each run records the CPU model, the number of CPUs, the memory, the kernel and Docker's version beside its numbers, because the runner pool mixes CPU models. The machine line above each table says which one these came from.
- **Nothing crosses a network.** The client, YorvoGate and Docker are on one machine, over unix sockets or loopback TCP. A real deployment adds its own network time, the same with or without the gate.
- **Through YorvoGate, and straight to Docker, in the same run.** Each request is sent three ways in turn: through a scope's own socket, through a token listener, and straight to Docker's socket. The order rotates with each sample, so the machine's noise falls on each alike. p50 is the median, and p99 the time that 99 of 100 requests stay under. A row's "added" is the gate's p50 minus Docker's, and "× Docker's" is the gate's p50 over Docker's.
- **Gate and Docker do the same work.** A scope's container list goes through the gate unfiltered, and the gate adds the scope's filter. The direct request gives Docker the same filter itself. A scope's image list isn't filtered on either side: the gate can't give Docker a filter, since a scope also sees the images in no protected namespace (such as `alpine`), so Docker builds its whole list either way. The image list's row is what the gate adds to that; on a host of many images, Docker's own list is most of a scope's wait.
- **The gate runs as in a small container:** with `GOMEMLIMIT=200MiB`, as [the image spool](configuration.md#the-image-spool) advises under a 256 MiB memory limit, with the per-scope [limits](configuration.md#limits) at their defaults, and with the policy of a site's containers that Quire Server uses (capabilities, no-new-privileges, ulimits, memory and pids), so a create is checked field by field.

## Results

The tables below are `results.md` from a full CI run of 2027-01-01 on commit 28b6b11, on GitHub's `ubuntu-26.04` runner with Docker Engine 29.10.0 on the containerd image store. 1.0.0 is the same gate code: between that commit and the release, only documentation changed. The run of the night before, on the same commit and CPU model, gave the same ratios to Docker's time within 0.05, except an image load's, which follows the disk (1.31 through a token listener). The regression gate's [`baseline.json`](../test/bench/baseline.json) is unchanged: the medians of three full CI runs of 2026-11-22, on Docker Engine 29.10.0, on three CPU models.

Measured 2027-01-01 (full run) on INTEL(R) XEON(R) PLATINUM 8573C, 4 CPUs, 15982 MiB; Linux 7.0.0-1024-azure; Docker 29.10.0 (API 1.57, overlayfs, containerd); go1.27.5; YorvoGate dev (28b6b11a9347).

### A. Latency, through YorvoGate and straight to Docker

| Request | Listener | Samples | Docker p50 / p99 | Through YorvoGate p50 / p99 | Added (p50) | × Docker's | Gated |
|---|---|---|---|---|---|---|---|
| `GET /_ping` | socket | 2000 | 172 µs / 380 µs | 412 µs / 917 µs | 240 µs | 2.40 | yes |
| `GET /_ping` | token | 2000 | 172 µs / 380 µs | 464 µs / 980 µs | 293 µs | 2.70 | yes |
| `GET /containers/json` | socket | 2000 | 48.60 ms / 53.11 ms | 49.56 ms / 54.74 ms | 965 µs | 1.02 | no |
| `GET /containers/json` | token | 2000 | 48.60 ms / 53.11 ms | 49.72 ms / 54.57 ms | 1.12 ms | 1.02 | no |
| `GET /containers/{id}/json` | socket | 2000 | 264 µs / 492 µs | 885 µs / 1.53 ms | 621 µs | 3.35 | yes |
| `GET /containers/{id}/json` | token | 2000 | 264 µs / 492 µs | 947 µs / 1.58 ms | 683 µs | 3.59 | yes |
| `POST /containers/create` | socket | 500 | 37.07 ms / 43.35 ms | 66.49 ms / 75.35 ms | 29.42 ms | 1.79 | yes |
| `POST /containers/create` | token | 500 | 37.07 ms / 43.35 ms | 65.65 ms / 74.13 ms | 28.59 ms | 1.77 | yes |
| `POST /containers/{id}/start` | socket | 500 | 118.41 ms / 127.39 ms | 119.89 ms / 130.65 ms | 1.48 ms | 1.01 | no |
| `POST /containers/{id}/start` | token | 500 | 118.41 ms / 127.39 ms | 120.36 ms / 132.34 ms | 1.95 ms | 1.02 | no |
| `exec: create, start, read` | socket | 300 | 48.73 ms / 52.58 ms | 51.21 ms / 54.67 ms | 2.49 ms | 1.05 | no |
| `exec: create, start, read` | token | 300 | 48.73 ms / 52.58 ms | 51.61 ms / 55.46 ms | 2.88 ms | 1.06 | no |
| `POST /images/load (1 GiB)` | socket | 5 | 9.78 s / 9.82 s | 12.10 s / 12.36 s | 2.32 s | 1.24 | no |
| `POST /images/load (1 GiB)` | token | 5 | 9.78 s / 9.82 s | 12.11 s / 12.19 s | 2.34 s | 1.24 | no |
| `GET /images/json` | socket | 20 | 19.32 s / 20.10 s | 19.38 s / 19.69 s | 58.32 ms | 1.00 | no |
| `GET /images/json` | token | 20 | 19.32 s / 20.10 s | 19.40 s / 19.88 s | 83.17 ms | 1.00 | no |

### B. Memory, 10 concurrent image lists on a host of 10000 images

10 scopes of 10 images each, 10 lists at once (1 per scope), 10 times. Docker loaded the 10000 images in 794 s.

| | Idle | Peak |
|---|---|---|
| Resident memory (VmRSS, VmHWM) | 17 MiB | 25 MiB |
| Go heap (`go_memstats_heap_alloc_bytes`) | 2.5 MiB | 7.7 MiB |

A list under that load: p50 118.34 s, p99 119.21 s.

### C. Scaling with scopes

| Scopes per listener | `check` | `serve`, every listener open | Refused request, token listener p50 / p99 | Refused request, scope socket p50 / p99 | Memory once up |
|---|---|---|---|---|---|
| 1 | 5.35 ms | 92.71 ms | 204 µs / 632 µs | 164 µs / 550 µs | 17 MiB |
| 100 | 11.96 ms | 112.98 ms | 211 µs / 967 µs | 176 µs / 1.12 ms | 24 MiB |
| 1000 | 61.15 ms | 215.79 ms | 213 µs / 894 µs | 170 µs / 798 µs | 45 MiB |
| 4000 | 228.18 ms | 586.66 ms | 209 µs / 675 µs | 166 µs / 437 µs | 107 MiB |
| 10000 | 565.74 ms | 1.38 s | 205 µs / 946 µs | 162 µs / 996 µs | 188 MiB |

At 10000 scopes, a changed scope file was in effect 3.98 s after it was written (scope status, asked with its SHA-256).

## What the numbers say

- **Most requests cost Docker's time, not the gate's.** A container list, a start and an exec are within 6% of Docker's own time: Docker's work hides the gate's check. On a host of 10,000 images, a scope's image list takes about 19.4 s through the gate and straight to Docker alike; nearly all of it is Docker building its whole list.
- **The quick requests show the gate most.** `_ping` and a container inspect take Docker about 172 µs and 264 µs, and the gate adds 240 to 680 µs to them: 2.4 to 3.6 × Docker's time, but still under a millisecond.
- **A create costs the most: the gate adds about 29 ms to it, for 1.8 × Docker's time.** Before Docker gets a create, the gate looks up what its body names, one call to Docker after another:
  - **the image,** by an image inspect. This is most of the added time. On the containerd image store, Docker works out an image's sizes for every inspect, which takes much longer than the other lookups. On one test machine the inspect took 370 ms of the 406 ms the gate added, against about 25 ms for each of the others.
  - **the container's name,** so a scope can't take one already in use;
  - **the networks and volumes** it would attach.

  The image lookup is the security check, and it can't be left out. Docker accepts an image ID prefix as short as four characters, so the gate resolves every image reference to its ID, refuses an image without a name the scope may use, and pins the create to that ID. There's no cheaper call: an image list filtered to one reference costs Docker about as much as the inspect. What a create costs through the gate therefore follows what an image inspect costs the host's Docker.

  For a site that's recreated a few times a day, the extra time is lost in the start that follows (a start is 120 ms here). A Compose project that creates many containers at once waits that long for each.
- **An image load waits for the disk.** The gate keeps a scope's archive in [the image spool](configuration.md#the-image-spool) and checks it whole before Docker gets any of it, so a 1 GiB load took 2.3 s longer in this run, through a token listener and a scope's socket alike (1.24 × Docker's time, 5 loads each): the disk's time to write the archive and read it again. It follows the disk: on CI's runners it ranged from 0.08 s to 3.4 s.
- **Memory follows the scopes' lists, not the host's.** With 10 image lists at once on a host of 10,000 images, the gate peaked at 25 MiB of resident memory (7.7 MiB of heap), from 17 MiB idle. It reads Docker's list one image at a time and passes on only the scope's.
- **The number of scopes barely moves a request.** A refused request takes about 0.20 ms on a token listener and 0.16 ms on a scope's socket, at 1 scope and at 10,000 alike. Loading the scopes is what grows: `check` takes 566 ms at 10,000 scopes, `serve` is ready in 1.4 s, and a changed scope file is in effect 4.0 s after it's written, the 2-second scan included.

## The regression gate

Every pull request runs the quick run, which leaves out B and the image requests, and samples less. It fails when a figure is past its threshold twice in a row, since a figure past it once is measured again. The night's full run is reported, never gated.

- **The overhead ratios** (A) are compared with [`test/bench/baseline.json`](../test/bench/baseline.json), the medians of three CI runs. A ratio more than 1.5 × its baseline's fails. A ratio is only gated where the gate is a visible share of the request's time: in the baseline, what the gate adds is at least 20% of Docker's p50. Where Docker's own work hides the gate (so far: a container list, a start, an exec), even a doubled check would sit inside the noise, so those rows are reported but not gated. A create is gated: the gate nearly doubles it, looking up the image, network and volume the body names. The table's last column says which rows are gated.
- **Scaling** (C) is held to fixed bounds, never to a baseline. A refused request's p50 at 10,000 scopes must be at most 1.5 × its p50 at 1 scope, on each listener. From 1,000 scopes to 10,000, `check` and `serve` may grow at most 1.5 × linearly (15 times as long). `check` at 10,000 scopes must take at most 30 seconds.
- **Only p50 is gated.** A regression in the tail (p99, the maximum) shows in the nightly full run's numbers, not as a failed pull request.
- **What the gate catches,** shown by breaking the gate on purpose: a 2 ms wait in every decision (the `_ping` and inspect ratios went from about 2–3 × Docker's time to 6 ×); a scope found by scanning them all (`check` grew 36 times from 1,000 scopes to 10,000, where it grows about 7.5 times); every pair of scopes compared (29 times). **What it doesn't:** a cost per request that grows by less than about half a request's time at 10,000 scopes. A scan of 10,000 scopes on every request adds about 0.15 ms, within the runner's noise; it's caught only where `check` does the same scan.

A change that's meant to move a gated figure updates `baseline.json` in the same pull request, from three CI runs' `bench` artifacts, and says why.
