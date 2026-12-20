---
name: networking
description: >-
  Use when implementing or reviewing read-only host network telemetry, IPv4
  routing inspection, authorized DNS/TCP health checks, throughput and rolling
  baseline math, or evidence-backed network fault diagnostics on macOS and Linux.
---

# Read-Only Network Diagnostics & Telemetry

Design network checks with explicit authorization, bounded execution, and strict separation between raw measurements and tentative diagnoses.

## Authorization & Probe Boundaries

- **Passive by default**: Without explicit target configuration, permit only aggregate local telemetry (non-loopback interface counts/byte totals and default IPv4 route status).
- **No implicit network actions**: Never perform subnet scans, ARP/neighbor sweeps, port scans, packet captures, traceroutes, credential checks, or interface/routing changes.
- **Explicit target opt-in only**:
  - Prompts, LLMs, or HTTP query inputs must NEVER supply hostnames, IPs, ports, or URLs.
  - Validate configured `dns_name` as a strict ASCII multi-label hostname with alphabetic TLD (no wildcards, IPs, schemes, or trailing dots in config).
  - Validate configured `service_ip` + `service_port` together, restricted to private/loopback IPv4 blocks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `127.0.0.0/8`) unless explicitly authorized otherwise.
- Rate-limit active probes per tool (e.g., 5s cooldown -> `status="rate_limited"`) and enforce strict async timeouts (`asyncio.timeout`) and byte size ceilings (`max_bytes`).

## Cross-Platform Passive Measurement

- **Interfaces (`psutil`)**:
  - Filter out `lo[0-9]*` and any interface with `"loopback"` in `state.flags.split(",")`.
  - Count total non-loopback interfaces and active (`isup`) interfaces; sum `bytes_sent` and `bytes_recv` only for active interfaces.
  - Never fabricate `0` counters when `stats` is empty, an interface disappears between `net_if_stats()` and `net_io_counters()`, or counters are negative—raise `OSError` -> `status="unavailable"`.
- **IPv4 default route**:
  - **Linux (`/proc/net/route`)**: Bounded binary read (<= 64 KiB), validate exact column header, hex flags/destination/mask widths, and `Iface != b"*"`. Require `Destination == Mask == 00000000`, `RTF_UP` (`0x0001`), and not `RTF_REJECT` (`0x0200`).
  - **macOS (`/sbin/route -n get -inet default`)**: Run via literal tuple with `shell=False`, `stdin=DEVNULL`, `env={"LC_ALL": "C"}`, short timeout (2s), and bounded output (<= 8 KiB). Treat empty stdout + `route: writing to routing socket: not in table` as `default_route=False`; validate `destination` (`default`/`0.0.0.0`), `mask`, and `<flags>` (`UP` present, disjoint from `REJECT`, `BLACKHOLE`, `HOST`).

## Active Check Semantics

- **DNS (`loop.getaddrinfo`)**:
  - Append a trailing `.` (`target.dns_name + "."`) so the system resolver does not leak queries via local DNS search suffixes.
  - Map `EAI_NONAME` / `EAI_NODATA` to `status="ok", resolved=False`. Treat `EAI_AGAIN`, `PermissionError`, `OSError`, and `TimeoutError` as inconclusive (`unavailable`/`timeout`), never as a negative DNS record.
  - Account for OS `getaddrinfo` threads potentially outliving Python's `asyncio.timeout`.
- **TCP (`loop.sock_connect`)**:
  - Create non-blocking `AF_INET, SOCK_STREAM` socket inside a `with` block so sockets always close on timeout or cancellation.
  - Connect using pre-validated `(str(IPv4Address(...)), port)` with zero DNS lookup and zero application payload (`send`/`sendall` never called).
  - Map `ConnectionRefusedError` to `status="ok", connected=False`; map timeouts/other `OSError`s to `timeout`/`unavailable`.

## Traffic Rates, Baselines & Epistemic Separation

- **Rate calculation**: Compute `8 * (delta_sent + delta_recv) / elapsed_seconds` only across strictly consecutive `status="ok"` interface snapshots where `simulated` matches, `interfaces_up` and `interfaces_total` are unchanged, `elapsed_seconds > 0`, deltas are non-negative (excluding counter resets/wraps), and `math.isfinite` holds.
- **Rolling baseline**: Maintain a bounded window (e.g., `deque(maxlen=30)`) using median + Median Absolute Deviation (`MAD`) after warmup (`>= 5` samples), flagging spikes above `max(6 * mad, center / 2, noise_floor)` and deduplicating active alerts. Never mix simulated and live streams.
- **Evidence vs. Inference**:
  - Only `status="ok"` evidence produces `Fact`s; timeouts/denials/failures become `missing` items, never faults.
  - Run an independent verifier to detect contradictory measurements across repeat observations and withhold fault hypotheses on conflict (`conflicting_evidence`).
  - Keep confidence heuristic and explicitly note unmeasured quantities (e.g., packet loss, jitter, link capacity, device identity).
