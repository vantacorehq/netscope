//! Userspace half of NetScope.
//!
//! Loads the cgroup/skb programs, reads the ring buffer, joins flows to
//! `/proc`, draws the TUI and serves Prometheus text.

use std::fs::File;
use std::io::IsTerminal;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context};
use aya::maps::{PerCpuArray, RingBuf};
use aya::programs::cgroup_skb::CgroupSkbLinkId;
use aya::programs::{CgroupAttachMode, CgroupSkb, CgroupSkbAttachType};
use aya::{include_bytes_aligned, Ebpf};
use clap::Parser;
use crossterm::event::{self, Event, KeyCode, KeyModifiers};
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use crossterm::ExecutableCommand;
use netscope_collector::{now_ms, read_socket_owners, Table};
use netscope_common::NetEvent;
use netscope_exporter::render;
use netscope_tui::draw;
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

#[derive(Debug, Parser)]
#[command(
    name = "netscope",
    version,
    about = "Linux cgroup/skb network observer"
)]
struct Opt {
    /// cgroup v2 directory the programs attach to.
    #[arg(long, default_value = "/sys/fs/cgroup")]
    cgroup: PathBuf,
    /// Prometheus listen address. Defaults to localhost.
    #[arg(long, default_value = "127.0.0.1:9108")]
    metrics: String,
    /// Optional bearer token required for GET/HEAD /metrics. Health checks remain public.
    #[arg(long, env = "NETSCOPE_METRICS_TOKEN")]
    metrics_token: Option<String>,
    /// Explicitly allow plaintext HTTP metrics on non-loopback interfaces.
    /// Prefer a TLS reverse proxy for remote scraping.
    #[arg(long)]
    allow_insecure_metrics: bool,
    /// Serve metrics only. Do not open a terminal UI.
    #[arg(long)]
    headless: bool,
    /// Exit after this many milliseconds.
    #[arg(long)]
    duration_ms: Option<u64>,
    /// Maximum number of distinct network flows retained in memory.
    #[arg(long, default_value_t = 100_000)]
    max_flows: usize,
    /// Expire flows after this many milliseconds without packets.
    #[arg(long, default_value_t = 300_000)]
    flow_ttl_ms: u64,
    /// Refresh process and container attribution at this interval.
    #[arg(long, default_value_t = 500)]
    enrich_interval_ms: u64,
}

#[derive(Debug)]
enum Fail {
    Env(String),
    Bug(anyhow::Error),
}

fn main() -> ExitCode {
    match run(Opt::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(Fail::Env(msg)) => {
            eprintln!("netscope: environment: {msg}");
            ExitCode::from(2)
        }
        Err(Fail::Bug(err)) => {
            eprintln!("netscope: error: {err:#}");
            ExitCode::from(1)
        }
    }
}

fn run(opt: Opt) -> Result<(), Fail> {
    if opt
        .metrics_token
        .as_ref()
        .is_some_and(|token| token.len() < 32)
    {
        return Err(Fail::Env(
            "NETSCOPE_METRICS_TOKEN must contain at least 32 bytes".into(),
        ));
    }
    validate_retention(&opt).map_err(Fail::Env)?;
    probe(&opt)?;

    // Validate all fallible runtime configuration before attaching programs.
    // Once attached, every early return must go through the explicit detach path.
    let addr: SocketAddr = opt
        .metrics
        .parse()
        .with_context(|| format!("metrics address {}", opt.metrics))
        .map_err(Fail::Bug)?;
    validate_metrics_bind(
        addr,
        opt.allow_insecure_metrics,
        opt.metrics_token.is_some(),
    )
    .map_err(Fail::Env)?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|err| Fail::Bug(err.into()))?;

    let mut ebpf = load_ebpf()?;
    let events = ebpf
        .take_map("EVENTS")
        .context("EVENTS map missing from the object")
        .map_err(Fail::Bug)?;
    let drops_map = ebpf
        .take_map("DROPS")
        .context("DROPS map missing from the object")
        .map_err(Fail::Bug)?;
    let mut ring = RingBuf::try_from(events).map_err(|err| Fail::Bug(anyhow!("{err}")))?;
    let drops: PerCpuArray<_, u64> =
        PerCpuArray::try_from(drops_map).map_err(|err| Fail::Bug(anyhow!("{err}")))?;
    let links = attach(&mut ebpf, &opt.cgroup)?;

    let table = Arc::new(Mutex::new(Table::with_limits(
        opt.max_flows,
        opt.flow_ttl_ms,
    )));
    let stop = Arc::new(AtomicBool::new(false));
    let reader_table = Arc::clone(&table);
    let reader_stop = Arc::clone(&stop);
    let reader = thread::spawn(move || {
        const MAX_BATCH: usize = 256;
        let mut batch = Vec::with_capacity(MAX_BATCH);
        while !reader_stop.load(Ordering::Relaxed) {
            batch.clear();
            let mut invalid = 0u64;
            let mut processed = 0usize;
            while processed < MAX_BATCH {
                let Some(item) = ring.next() else {
                    break;
                };
                processed += 1;
                if item.len() != std::mem::size_of::<NetEvent>() {
                    invalid = invalid.saturating_add(1);
                    continue;
                }
                let mut event = NetEvent::zero();
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        item.as_ptr(),
                        &mut event as *mut NetEvent as *mut u8,
                        std::mem::size_of::<NetEvent>(),
                    );
                }
                if !event.is_valid() {
                    invalid = invalid.saturating_add(1);
                    continue;
                }
                batch.push(event);
            }

            let batch_now = now_ms();
            let mut table = reader_table.lock().expect("table");
            table.record_invalid_events(invalid);
            for event in &batch {
                table.ingest(event, batch_now);
            }
            if let Ok(values) = drops.get(&0, 0) {
                let total = values.iter().copied().fold(0u64, u64::saturating_add);
                table.set_drops(total);
            }
            table.prune(now_ms());
            drop(table);

            if processed == 0 {
                thread::sleep(Duration::from_millis(20));
            }
        }
    });

    let metrics_token = opt.metrics_token.map(Arc::<str>::from);
    let bound = match rt.block_on(serve_metrics(
        addr,
        Arc::clone(&table),
        Arc::clone(&stop),
        metrics_token,
    )) {
        Ok(bound) => bound,
        Err(error) => {
            // The ring-buffer reader is already running. A bind failure must
            // stop and join it before the eBPF object and its maps are dropped.
            stop.store(true, Ordering::Release);
            let _ = reader.join();
            detach(&mut ebpf, links);
            drop(ebpf);
            return Err(error);
        }
    };
    eprintln!("netscope: metrics http://{bound}/metrics");

    let enrich_table = Arc::clone(&table);
    let enrich_stop = Arc::clone(&stop);
    rt.spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(opt.enrich_interval_ms));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            if enrich_stop.load(Ordering::Relaxed) {
                break;
            }
            let Ok(owners) =
                tokio::task::spawn_blocking(|| read_socket_owners(Path::new("/proc"))).await
            else {
                continue;
            };
            enrich_table.lock().expect("table").enrich(&owners);
        }
    });

    let ui = if opt.headless {
        rt.block_on(wait_headless(opt.duration_ms));
        Ok(())
    } else {
        let deadline = opt
            .duration_ms
            .map(|ms| Instant::now() + Duration::from_millis(ms));
        let ui_table = Arc::clone(&table);
        let ui_stop = Arc::clone(&stop);
        // Keep Tokio's network and enrichment tasks running while the
        // synchronous terminal event loop blocks on keyboard input.
        rt.block_on(async move {
            tokio::task::spawn_blocking(move || run_tui(&ui_table, &ui_stop, deadline))
                .await
                .map_err(|error| Fail::Bug(anyhow!("TUI task failed: {error}")))?
        })
    };

    stop.store(true, Ordering::Relaxed);
    let _ = reader.join();
    detach(&mut ebpf, links);
    drop(ebpf);
    let snap = table.lock().expect("table").snapshot();
    eprintln!(
        "netscope: stopped events={} drops={} flows={} bytes={}",
        snap.events,
        snap.drops,
        snap.flows.len(),
        snap.bytes
    );
    ui
}

fn probe(opt: &Opt) -> Result<(), Fail> {
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let kernel = kernel.trim();
    let btf = Path::new("/sys/kernel/btf/vmlinux").exists();
    let jit = std::fs::read_to_string("/proc/sys/net/core/bpf_jit_enable").ok();
    let tracefs = Path::new("/sys/kernel/tracing/events").exists()
        || Path::new("/sys/kernel/debug/tracing/events").exists();
    eprintln!(
        "netscope: kernel={kernel} btf={btf} bpf_jit={} tracefs={tracefs} cgroup={}",
        jit.as_deref().map(str::trim).unwrap_or("absent"),
        opt.cgroup.display()
    );
    validate_cgroup_v2(&opt.cgroup).map_err(Fail::Env)?;
    Ok(())
}

fn validate_retention(opt: &Opt) -> Result<(), String> {
    if opt.max_flows == 0 {
        return Err("--max-flows must be greater than zero".into());
    }
    if opt.flow_ttl_ms == 0 {
        return Err("--flow-ttl-ms must be greater than zero".into());
    }
    if opt.enrich_interval_ms == 0 {
        return Err("--enrich-interval-ms must be greater than zero".into());
    }
    Ok(())
}

fn validate_metrics_bind(
    addr: SocketAddr,
    allow_insecure: bool,
    has_token: bool,
) -> Result<(), String> {
    if !addr.ip().is_loopback() {
        if !allow_insecure {
            return Err(format!(
                "metrics listener {addr} uses plaintext HTTP on a non-loopback interface; bind to localhost, put a TLS reverse proxy in front, or explicitly opt in with --allow-insecure-metrics on a trusted network"
            ));
        }
        if !has_token {
            return Err(format!(
                "metrics listener {addr} requires NETSCOPE_METRICS_TOKEN when bound outside loopback"
            ));
        }
    }
    Ok(())
}

fn validate_cgroup_v2(path: &Path) -> Result<(), String> {
    if !path.is_dir() {
        return Err(format!("{} is not a cgroup directory", path.display()));
    }
    // cgroup.procs exists in both v1 and v2. cgroup.controllers is the
    // distinguishing v2 interface; checking only cgroup.procs accepted v1
    // hierarchies and deferred the inevitable failure to BPF attach.
    if !path.join("cgroup.procs").is_file()
        || std::fs::read_to_string(path.join("cgroup.controllers")).is_err()
    {
        return Err(format!(
            "{} does not expose the cgroup v2 interface (expected cgroup.procs and readable cgroup.controllers)",
            path.display()
        ));
    }
    Ok(())
}

fn load_ebpf() -> Result<Ebpf, Fail> {
    let rlim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    unsafe {
        libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim);
    }
    let bytes = include_bytes_aligned!(concat!(env!("OUT_DIR"), "/netscope"));
    Ebpf::load(bytes).map_err(|err| classify(err.into()))
}

struct Links {
    ingress: CgroupSkbLinkId,
    egress: CgroupSkbLinkId,
}

fn attach(ebpf: &mut Ebpf, cgroup: &Path) -> Result<Links, Fail> {
    let file = File::open(cgroup).map_err(|err| {
        if err.kind() == std::io::ErrorKind::PermissionDenied
            || err.kind() == std::io::ErrorKind::NotFound
        {
            Fail::Env(format!("open {}: {err}", cgroup.display()))
        } else {
            Fail::Bug(err.into())
        }
    })?;

    let ingress_id = {
        let ingress: &mut CgroupSkb = ebpf
            .program_mut("netscope_ingress")
            .context("program netscope_ingress missing")
            .map_err(Fail::Bug)?
            .try_into()
            .map_err(|err: aya::programs::ProgramError| classify(err.into()))?;
        ingress.load().map_err(|err| classify(err.into()))?;
        ingress
            .attach(
                &file,
                CgroupSkbAttachType::Ingress,
                CgroupAttachMode::Single,
            )
            .map_err(|err| classify(err.into()))?
    };
    let egress_result = (|| {
        let egress: &mut CgroupSkb = ebpf
            .program_mut("netscope_egress")
            .context("program netscope_egress missing")
            .map_err(Fail::Bug)?
            .try_into()
            .map_err(|err: aya::programs::ProgramError| classify(err.into()))?;
        egress.load().map_err(|err| classify(err.into()))?;
        egress
            .attach(&file, CgroupSkbAttachType::Egress, CgroupAttachMode::Single)
            .map_err(|err| classify(err.into()))
    })();
    let egress_id = match egress_result {
        Ok(id) => id,
        Err(error) => {
            // Ingress was already attached. Roll it back if the second
            // attachment fails so a failed startup never leaves half of the
            // observer installed on the target cgroup.
            if let Some(program) = ebpf.program_mut("netscope_ingress") {
                if let Ok(program) = <&mut CgroupSkb>::try_from(program) {
                    let _ = program.detach(ingress_id);
                }
            }
            return Err(error);
        }
    };
    eprintln!("netscope: attached cgroup_skb ingress+egress");
    Ok(Links {
        ingress: ingress_id,
        egress: egress_id,
    })
}

fn detach(ebpf: &mut Ebpf, links: Links) {
    if let Some(program) = ebpf.program_mut("netscope_ingress") {
        if let Ok(program) = <&mut CgroupSkb>::try_from(program) {
            let _ = program.detach(links.ingress);
        }
    }
    if let Some(program) = ebpf.program_mut("netscope_egress") {
        if let Ok(program) = <&mut CgroupSkb>::try_from(program) {
            let _ = program.detach(links.egress);
        }
    }
}

fn classify(err: anyhow::Error) -> Fail {
    let text = format!("{err:#}");
    let lower = text.to_ascii_lowercase();
    if lower.contains("operation not permitted")
        || lower.contains("permission denied")
        || lower.contains("eperm")
        || lower.contains("eacces")
    {
        let extra = if lower.contains("bpf_link_create") {
            " The program loaded. Attach was refused. On a nested cgroup this is what the kernel returns when a parent already has a non-overridable cgroup-bpf program, or when this namespace cannot create bpf links. No packets were counted."
        } else {
            ""
        };
        Fail::Env(format!("{text}{extra}"))
    } else {
        Fail::Bug(err)
    }
}

fn bearer_authorized(request: &str, expected: &str) -> bool {
    let supplied = request.lines().skip(1).find_map(|line| {
        let (name, value) = line.split_once(':')?;
        if name.eq_ignore_ascii_case("authorization") {
            let (scheme, credentials) = value.trim().split_once(' ')?;
            if scheme.eq_ignore_ascii_case("Bearer") {
                Some(credentials.trim())
            } else {
                None
            }
        } else {
            None
        }
    });
    let Some(supplied) = supplied else {
        return false;
    };
    // Compare all bytes and fold the length difference into the result.
    // This avoids an early-exit prefix comparison for secret material.
    let left = supplied.as_bytes();
    let right = expected.as_bytes();
    let mut difference = left.len() ^ right.len();
    for index in 0..left.len().max(right.len()) {
        difference |= usize::from(*left.get(index).unwrap_or(&0) ^ *right.get(index).unwrap_or(&0));
    }
    difference == 0
}

async fn serve_metrics(
    addr: SocketAddr,
    table: Arc<Mutex<Table>>,
    stop: Arc<AtomicBool>,
    token: Option<Arc<str>>,
) -> Result<SocketAddr, Fail> {
    let listener = TcpListener::bind(addr).await.map_err(|err| {
        if err.kind() == std::io::ErrorKind::PermissionDenied {
            Fail::Env(format!("bind {addr}: {err}"))
        } else {
            Fail::Bug(err.into())
        }
    })?;
    let bound = listener.local_addr().map_err(|err| Fail::Bug(err.into()))?;
    // Bound per-connection tasks and their socket buffers. Metrics endpoints
    // are often exposed to a scrape network; a burst of idle clients must not
    // create an unbounded number of Tokio tasks.
    const MAX_METRICS_CONNECTIONS: usize = 64;
    let permits = Arc::new(Semaphore::new(MAX_METRICS_CONNECTIONS));
    tokio::spawn(async move {
        loop {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            let accepted =
                tokio::time::timeout(Duration::from_millis(200), listener.accept()).await;
            let (mut socket, _) = match accepted {
                Err(_) => continue,
                Ok(Ok(connection)) => connection,
                // A persistent listener error must not turn this task into a
                // tight retry loop that burns a CPU core.
                Ok(Err(_)) => break,
            };
            let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                // Shed excess scrapes instead of allowing unbounded task growth.
                drop(socket);
                continue;
            };
            let table = Arc::clone(&table);
            let token = token.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let mut buf = [0u8; 1024];
                let read_result = tokio::time::timeout(Duration::from_millis(500), async {
                    let mut used = 0usize;
                    loop {
                        if used == buf.len() {
                            break;
                        }
                        let count = socket.read(&mut buf[used..]).await?;
                        if count == 0 {
                            break;
                        }
                        used += count;
                        if buf[..used].windows(4).any(|window| window == b"\r\n\r\n") {
                            break;
                        }
                    }
                    Ok::<usize, std::io::Error>(used)
                })
                .await;
                let Ok(Ok(used)) = read_result else {
                    return;
                };
                if used == 0 {
                    return;
                }
                // Never interpret a truncated header block as a complete
                // request: an Authorization header may be beyond this cap.
                if !buf[..used].windows(4).any(|window| window == b"\r\n\r\n") {
                    let _ = tokio::time::timeout(Duration::from_secs(2), async {
                        socket
                            .write_all(
                                b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 18\r\nConnection: close\r\n\r\nheaders too large\n",
                            )
                            .await
                    })
                    .await;
                    return;
                }

                let request_text = String::from_utf8_lossy(&buf[..used]);
                let mut parts = request_text
                    .lines()
                    .next()
                    .unwrap_or("")
                    .split_ascii_whitespace();
                let method = parts.next().unwrap_or("");
                let target = parts.next().unwrap_or("");
                let version = parts.next().unwrap_or("");
                let authorized = token
                    .as_deref()
                    .is_none_or(|expected| bearer_authorized(&request_text, expected));
                let (status, body, content_length) =
                    if version != "HTTP/1.0" && version != "HTTP/1.1" {
                        ("400 Bad Request", "bad request\n".to_string(), 12usize)
                    } else if target == "/metrics" && !authorized {
                        ("401 Unauthorized", "unauthorized\n".to_string(), 13usize)
                    } else if target == "/metrics" && (method == "GET" || method == "HEAD") {
                        let metrics = {
                            let snap = table.lock().expect("table").snapshot();
                            render(&snap)
                        };
                        let length = metrics.len();
                        let body = if method == "HEAD" {
                            String::new()
                        } else {
                            metrics
                        };
                        ("200 OK", body, length)
                    } else if target == "/healthz" && method == "GET" {
                        ("200 OK", "ok\n".to_string(), 3usize)
                    } else if target == "/metrics" || target == "/healthz" {
                        (
                            "405 Method Not Allowed",
                            "method not allowed\n".to_string(),
                            19usize,
                        )
                    } else {
                        ("404 Not Found", "not found\n".to_string(), 10usize)
                    };
                let header = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {content_length}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
                );
                // A client that stops reading must not pin a connection
                // permit and Tokio task indefinitely.
                let _ = tokio::time::timeout(Duration::from_secs(2), async {
                    socket.write_all(header.as_bytes()).await?;
                    if !body.is_empty() {
                        socket.write_all(body.as_bytes()).await?;
                    }
                    Ok::<(), std::io::Error>(())
                })
                .await;
            });
        }
    });
    Ok(bound)
}

async fn wait_headless(duration_ms: Option<u64>) {
    match duration_ms {
        Some(ms) => {
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(ms)) => {}
                _ = tokio::signal::ctrl_c() => {}
            }
        }
        None => {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}

fn run_tui(table: &Mutex<Table>, stop: &AtomicBool, deadline: Option<Instant>) -> Result<(), Fail> {
    if !std::io::stdout().is_terminal() {
        return Err(Fail::Env(
            "stdout is not a terminal; pass --headless".into(),
        ));
    }
    enable_raw_mode().map_err(|err| Fail::Bug(err.into()))?;
    let mut stdout = std::io::stdout();
    if let Err(error) = stdout.execute(EnterAlternateScreen) {
        disable_raw_mode().ok();
        return Err(Fail::Bug(error.into()));
    }
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = match Terminal::new(backend) {
        Ok(terminal) => terminal,
        Err(error) => {
            disable_raw_mode().ok();
            let _ = std::io::stdout().execute(LeaveAlternateScreen);
            return Err(Fail::Bug(error.into()));
        }
    };
    let result = (|| -> Result<(), Fail> {
        // Snapshotting clones and sorts the flow table. Keep drawing responsive
        // without repeating that O(n log n) work on every 200 ms input poll.
        let mut snap = table.lock().expect("table").snapshot();
        let mut last_snapshot = Instant::now();
        loop {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            if deadline.is_some_and(|d| Instant::now() >= d) {
                break;
            }
            if last_snapshot.elapsed() >= Duration::from_secs(1) {
                snap = table.lock().expect("table").snapshot();
                last_snapshot = Instant::now();
            }
            terminal
                .draw(|frame| draw(frame, &snap))
                .map_err(|err| Fail::Bug(err.into()))?;
            if event::poll(Duration::from_millis(200)).map_err(|err| Fail::Bug(err.into()))? {
                if let Event::Key(key) = event::read().map_err(|err| Fail::Bug(err.into()))? {
                    let quit = matches!(key.code, KeyCode::Char('q') | KeyCode::Esc)
                        || (key.modifiers.contains(KeyModifiers::CONTROL)
                            && matches!(key.code, KeyCode::Char('c') | KeyCode::Char('C')));
                    if quit {
                        break;
                    }
                }
            }
        }
        Ok(())
    })();
    disable_raw_mode().ok();
    let _ = terminal.backend_mut().execute(LeaveAlternateScreen);
    let _ = terminal.show_cursor();
    result
}

#[cfg(test)]
mod metrics_http_tests {
    use super::*;
    use tokio::net::TcpStream;

    async fn request(addr: SocketAddr, request: &str) -> String {
        let mut socket = TcpStream::connect(addr).await.unwrap();
        socket.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), socket.read_to_end(&mut response))
            .await
            .expect("HTTP response timed out")
            .unwrap();
        String::from_utf8(response).unwrap()
    }

    #[test]
    fn bearer_auth_requires_a_matching_token_and_accepts_case_insensitive_header_names() {
        let expected = "0123456789abcdef0123456789abcdef";
        assert!(bearer_authorized("GET /metrics HTTP/1.1\r\nAuthorization: Bearer 0123456789abcdef0123456789abcdef\r\n\r\n", expected));
        assert!(bearer_authorized("GET /metrics HTTP/1.1\r\naUtHoRiZaTiOn: bearer 0123456789abcdef0123456789abcdef\r\n\r\n", expected));
        assert!(!bearer_authorized(
            "GET /metrics HTTP/1.1\r\n\r\n",
            expected
        ));
        assert!(!bearer_authorized(
            "GET /metrics HTTP/1.1\r\nAuthorization: Bearer wrong\r\n\r\n",
            expected
        ));
    }

    #[test]
    fn metrics_listener_requires_explicit_opt_in_for_non_loopback_http() {
        let loopback: SocketAddr = "127.0.0.1:9108".parse().unwrap();
        let public: SocketAddr = "0.0.0.0:9108".parse().unwrap();
        assert!(validate_metrics_bind(loopback, false, false).is_ok());
        assert!(validate_metrics_bind(public, false, false).is_err());
        assert!(validate_metrics_bind(public, true, false).is_err());
        assert!(validate_metrics_bind(public, true, true).is_ok());
    }

    #[test]
    fn flow_retention_configuration_is_rejected_when_zero() {
        let mut opt = Opt::parse_from(["netscope", "--max-flows", "0"]);
        assert_eq!(
            validate_retention(&opt).unwrap_err(),
            "--max-flows must be greater than zero"
        );
        opt.max_flows = 1;
        opt.flow_ttl_ms = 0;
        assert_eq!(
            validate_retention(&opt).unwrap_err(),
            "--flow-ttl-ms must be greater than zero"
        );
        opt.flow_ttl_ms = 1;
        opt.enrich_interval_ms = 0;
        assert_eq!(
            validate_retention(&opt).unwrap_err(),
            "--enrich-interval-ms must be greater than zero"
        );
    }

    #[test]
    fn cgroup_probe_rejects_v1_like_directory_and_accepts_v2_interface() {
        let path = std::env::temp_dir().join(format!(
            "netscope-cgroup-probe-{}-{:?}",
            std::process::id(),
            thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        std::fs::write(path.join("cgroup.procs"), "").unwrap();

        let error = validate_cgroup_v2(&path).unwrap_err();
        assert!(error.contains("cgroup v2 interface"));

        std::fs::write(path.join("cgroup.controllers"), "cpu memory\n").unwrap();
        assert!(validate_cgroup_v2(&path).is_ok());
        std::fs::remove_dir_all(path).unwrap();
    }

    #[tokio::test]
    async fn metrics_listener_serves_health_metrics_and_method_errors() {
        let table = Arc::new(Mutex::new(Table::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let addr = serve_metrics(
            "127.0.0.1:0".parse().unwrap(),
            table,
            Arc::clone(&stop),
            None,
        )
        .await
        .unwrap();

        let health = request(addr, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(health.starts_with("HTTP/1.1 200 OK"));
        assert!(health.ends_with("ok\n"));

        let metrics = request(addr, "GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(metrics.starts_with("HTTP/1.1 200 OK"));
        assert!(metrics.contains("netscope_events_total"));

        let head = request(addr, "HEAD /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(head.starts_with("HTTP/1.1 200 OK"));
        assert!(!head.contains("netscope_events_total"));
        let get_length = metrics
            .split("\r\n")
            .find_map(|line| line.strip_prefix("Content-Length: "))
            .unwrap();
        let head_length = head
            .split("\r\n")
            .find_map(|line| line.strip_prefix("Content-Length: "))
            .unwrap();
        assert_eq!(get_length, head_length);

        let missing = request(addr, "GET /missing HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(missing.starts_with("HTTP/1.1 404 Not Found"));

        let wrong_method = request(addr, "POST /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(wrong_method.starts_with("HTTP/1.1 405 Method Not Allowed"));

        let prefix = "GET /metrics HTTP/1.1\r\nX-Fill: ";
        let oversized = format!("{prefix}{}\r\n", "x".repeat(1024 - prefix.len() - 2));
        assert_eq!(oversized.len(), 1024);
        let oversized_response = request(addr, &oversized).await;
        assert!(oversized_response.starts_with("HTTP/1.1 431 Request Header Fields Too Large"));

        stop.store(true, Ordering::Relaxed);
    }

    #[tokio::test]
    async fn protected_metrics_reject_missing_tokens_and_keep_health_public() {
        let table = Arc::new(Mutex::new(Table::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let token: Arc<str> = Arc::from("0123456789abcdef0123456789abcdef");
        let addr = serve_metrics(
            "127.0.0.1:0".parse().unwrap(),
            table,
            Arc::clone(&stop),
            Some(Arc::clone(&token)),
        )
        .await
        .unwrap();

        let denied = request(addr, "GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(denied.starts_with("HTTP/1.1 401 Unauthorized"));

        let allowed = request(
            addr,
            &format!(
                "GET /metrics HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\n\r\n"
            ),
        )
        .await;
        assert!(allowed.starts_with("HTTP/1.1 200 OK"));
        assert!(allowed.contains("netscope_events_total"));

        let health = request(addr, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(health.starts_with("HTTP/1.1 200 OK"));
        stop.store(true, Ordering::Release);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn metrics_remain_responsive_while_blocking_ui_worker_runs() {
        let table = Arc::new(Mutex::new(Table::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let addr = serve_metrics(
            "127.0.0.1:0".parse().unwrap(),
            table,
            Arc::clone(&stop),
            None,
        )
        .await
        .unwrap();

        let ui_worker = tokio::task::spawn_blocking(|| {
            thread::sleep(Duration::from_millis(100));
        });
        let response = request(addr, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(response.starts_with("HTTP/1.1 200 OK"));
        assert!(response.ends_with("ok\n"));
        ui_worker.await.unwrap();
        stop.store(true, Ordering::Release);
    }
}
