# NetScope

[![CI](https://github.com/vantacorehq/netscope/actions/workflows/ci.yml/badge.svg)](https://github.com/vantacorehq/netscope/actions/workflows/ci.yml) ![Rust / eBPF](https://img.shields.io/badge/Rust-eBPF-DEA584?logo=rust&logoColor=white) ![License: AGPL-3.0-only](https://img.shields.io/badge/License-AGPL--3.0--only-blue)

<p align="center">
  <img src="docs/architecture.svg" alt="Network observability pipeline" width="100%">
</p>
Linux network observability based on cgroup/skb eBPF events.

NetScope parses TCP and UDP packets in the kernel, sends bounded event records through a ring buffer, correlates flows with process metadata from `/proc`, and exposes a terminal interface and Prometheus metrics. The userspace reader validates records and drains at most 256 events per batch, taking the flow-table mutex once per batch rather than once per event. It observes traffic; it does not generate packets or fabricate flows.

## Architecture

```text
cgroup/skb ingress + egress
          |
bounded IPv4 / IPv6 parser
          |
     eBPF ring buffer
          |
      userspace agent
       |    |     |
     flows  TUI  /metrics
       |
  /proc socket and process correlation
```

The eBPF event contains addresses, ports, protocol, direction, and IP length. Process metadata is enriched from `/proc`; it is not read directly from `bpf_get_current_pid_tgid` in the cgroup/skb program. Short-lived sockets can disappear before the attribution scan and remain attributed to pid 0. The scan interval is configurable.

## Workspace

| Crate | Responsibility |
|---|---|
| `ebpf` | cgroup/skb programs for `bpfel-unknown-none` |
| `common` | POD `NetEvent` shared with userspace |
| `collector` | Flow table and `/proc` correlation |
| `exporter` | Prometheus text rendering |
| `tui` | Terminal rendering |
| `agent` | Program loading, event collection, metrics server, and TUI |

The collector indexes socket tuples and listener fallbacks by protocol, address family, and local port. Socket tables are read once per distinct process network namespace and cached by namespace inode. Inaccessible process or namespace metadata remains unattributed rather than being guessed. Shared sockets use a deterministic representative process (lowest PID, then command and container ID), so attribution does not depend on /proc enumeration order. The TUI groups outbound flows by remote service port and switches inbound flows to the local listening port when a matching listener is observed.

## Build

Userspace crates use stable Rust. Building the eBPF object requires nightly Rust with `rust-src` and `bpf-linker 0.13.0`.

```bash
rustup toolchain install nightly --profile minimal --component rust-src
# Install bpf-linker 0.13.0 and make it available on PATH.
cargo test --workspace --exclude netscope-ebpf
cargo build --release -p netscope
```

A plain `cargo test --workspace` attempts to compile the eBPF crate for the host target and is not the supported userspace test command. The eBPF object is built through `agent/build.rs`.

## Run

```bash
sudo ./target/release/netscope
sudo ./target/release/netscope --headless --metrics 127.0.0.1:9108
sudo ./target/release/netscope --cgroup /sys/fs/cgroup --duration-ms 10000 --headless
sudo ./target/release/netscope --max-flows 250000 --flow-ttl-ms 120000 --enrich-interval-ms 250
```

The TUI exits on `q` or Esc. Headless mode serves metrics until Ctrl-C or the configured duration.

Exit codes: `0` means attached, ran, and detached; `2` means required kernel support or privileges are unavailable; `1` means another error, including verifier rejection.

## Metrics and access control

The HTTP listener supports `GET`/`HEAD /metrics` and `GET /healthz`. Unknown paths return 404; unsupported methods return 405. Metrics bind to localhost by default.

A non-loopback listener requires both `--allow-insecure-metrics` and `NETSCOPE_METRICS_TOKEN`, a high-entropy secret of at least 32 bytes. In that mode, `/metrics` requires `Authorization: Bearer <token>`; `/healthz` remains unauthenticated.

Remote mode is plaintext HTTP. The bearer token is not encrypted in transit; use a TLS reverse proxy and keep NetScope bound to loopback. Request reads are capped at 500 ms, response writes at 2 s, and concurrent connections at 64.

Exported counters include `netscope_events_total`, `netscope_ringbuf_drops_total`, and `netscope_flow_bytes_total`. Per-flow series include direction, protocol, local/remote addresses and ports, pid, command, and container id. Byte counts use IP packet length at the cgroup/skb hook, including the IP header.

## Kernel and parser boundaries

- Requires Linux cgroup v2 and permission to load and attach cgroup/skb programs.
- IPv4 options and non-initial IPv4 fragments are ignored.
- IPv6 parsing follows at most six common extension headers. Non-initial fragments, ESP, jumbograms, unknown extension protocols, and longer chains are ignored.
- eBPF programs return 1 on every path, including parse misses, so the observer does not drop packets.
- The ring buffer is 1 MiB. Per-CPU drop counters are summed for the exported metric.
- Flow state expires after five minutes idle and is capped at 100,000 entries by default. `--max-flows`, `--flow-ttl-ms`, and `--enrich-interval-ms` tune memory retention and process/container attribution cadence. All three values must be positive.
- Attaching to the root cgroup observes every process in that cgroup, including the agent.

## Collector benchmark

The userspace CI runs `cargo bench -p netscope-collector --bench flow_table` and archives the output. It measures 100,000 deterministic in-memory packet events across 20,000 distinct flows and separately measures snapshot construction, reporting p50/p99 latency and p50 throughput over 31 rounds. The fixture does not attach eBPF programs, generate network traffic, or measure kernel-hook throughput.

## Validation notes

The recorded test environment built the eBPF object and loaded ingress and egress programs, but cgroup link attachment failed with `EPERM`; no live packets were counted there. Userspace tests passed, including collector ingest of 200,000 events. The recorded 1,749,434 events/s is a userspace HashMap-ingest measurement, not kernel-hook throughput.

CI tests supported userspace crates on stable Rust and builds the eBPF object in a separate nightly job. Neither job proves that a particular host permits live cgroup attachment.

## License

The project is licensed under AGPL-3.0-only. The eBPF component uses GPL-compatible licensing for kernel helper compatibility. See [LICENSE](LICENSE). Commercial licensing is available under a separate signed agreement; see [COMMERCIAL.md](COMMERCIAL.md).
