<p align="center">
  <img src="banner.svg" alt="NetScope — Linux network observability" width="100%">
</p>

# NetScope

**Linux network observability built around cgroup/skb eBPF events.**

NetScope parses TCP and UDP packets in the kernel, transports bounded event records through a ring buffer, correlates flows with process metadata from `/proc`, and exposes a terminal interface and Prometheus endpoint. It reports observed events; it does not generate packets or fabricate flows.

## Data path

```text
cgroup/skb ingress + egress
        │
        ├─ bounded IPv4 / IPv6 parser
        ▼
     eBPF ring buffer
        ▼
   userspace agent
        ├─ flow table
        ├─ /proc socket and process correlation
        ├─ terminal UI
        └─ GET /metrics
```

The eBPF program records addresses, ports, protocol, direction, and IP length. `cgroup_skb` does not expose the process id through `bpf_get_current_pid_tgid`; pid, command, and container metadata are enriched from `/proc`. Short-lived sockets may disappear before the 500 ms scan, in which case the packet remains counted with pid 0.

## Workspace

| Crate | Responsibility |
|---|---|
| `ebpf` | cgroup/skb programs, built for `bpfel-unknown-none` |
| `common` | POD `NetEvent` shared with userspace |
| `collector` | Flow table and `/proc` join |
| `exporter` | Prometheus text rendering |
| `tui` | Ratatui terminal rendering |
| `agent` | Loads and attaches programs, reads events, serves metrics, draws UI |

The collector indexes exact socket tuples and listener fallbacks by protocol, address family, and local port. Established-socket matches take priority over local-address and wildcard listeners. Socket tables are read once per distinct process network namespace and cached by namespace inode, so process attribution also works for containers using separate network namespaces; processes whose namespace or procfs entries are inaccessible remain unattributed rather than being assigned a guessed owner.

## Build

Userspace uses stable Rust. The eBPF object requires nightly Rust with `rust-src`, plus `bpf-linker` 0.13.0.

```bash
rustup toolchain install nightly --profile minimal --component rust-src
# Install bpf-linker 0.13.0 and put it on PATH.
cargo test --workspace --exclude netscope-ebpf
cargo build --release -p netscope
```

A plain `cargo test --workspace` attempts to compile the eBPF crate for the host target and is not the supported userspace test command. The object is built through `agent/build.rs`.

## Run

```bash
sudo ./target/release/netscope
sudo ./target/release/netscope --headless --metrics 127.0.0.1:9108
sudo ./target/release/netscope --cgroup /sys/fs/cgroup --duration-ms 10000 --headless
```

The TUI exits on `q` or Esc. Headless mode serves metrics until Ctrl-C or the requested duration.

Exit codes: 0 means attached, ran, and detached; 2 means required kernel support or privileges are unavailable; 1 means another error, including verifier rejection.

## Metrics and access control

The HTTP listener supports `GET`/`HEAD /metrics` and `GET /healthz`. Unknown paths return 404; unsupported methods return 405. Metrics bind to localhost by default. A non-loopback listener requires both the explicit `--allow-insecure-metrics` flag and `NETSCOPE_METRICS_TOKEN`, a high-entropy secret of at least 32 bytes; startup is rejected if either is missing. `/metrics` then requires `Authorization: Bearer <token>`. `/healthz` remains unauthenticated.

The remote mode is still plaintext HTTP: the bearer token is not encrypted in transit. Prefer a TLS reverse proxy and keep NetScope bound to loopback. Request reads are capped at 500 ms, response writes at 2 s, and concurrent connections at 64.

Exported counters include `netscope_events_total`, `netscope_ringbuf_drops_total`, and `netscope_flow_bytes_total`. Per-flow byte series include direction, protocol, local/remote addresses and ports, pid, command, and container id. Byte counts reflect IP packet length at the cgroup/skb hook, including the IP header.

## Kernel and parser boundaries

- Requires Linux cgroup v2 and permission to load and attach cgroup/skb programs.
- IPv4 options and non-initial IPv4 fragments are ignored.
- IPv6 parsing follows at most six common extension headers. Non-initial fragments, ESP, jumbograms, unknown extension protocols, and longer chains are ignored.
- eBPF programs return 1 on every path, including parse misses, so packets are not dropped by the observer.
- The ring buffer is 1 MiB. Per-CPU drop counters are summed for the exported metric.
- Flow state expires after five minutes idle and is capped at 100,000 entries.
- Attaching to the root cgroup observes every process in that cgroup, including the agent.

## Environment-specific validation

The recorded test environment built the eBPF object and successfully loaded both ingress and egress programs, but cgroup link attachment failed with `EPERM`. No live packets were counted in that environment. Userspace tests passed, including collector ingest of 200,000 events; the recorded 1,749,434 events/s is a userspace HashMap ingest measurement, not kernel-hook throughput.

The CI workflow tests supported userspace crates on stable Rust and builds the eBPF object in a separate nightly job. Neither job claims to prove that a particular host permits live cgroup attachment.

## Docker

```bash
docker build -t netscope .
docker run --rm --privileged --pid=host --network=host netscope \
  cargo test --test live -- --nocapture
```

The Dockerfile is a build recipe; Docker execution was not demonstrated in the environment used to produce the current repository state.

## License

Userspace Rust sources are MIT. The eBPF object declares GPL compatibility because the kernel requires a GPL-compatible license section for the GPL helpers it calls.
