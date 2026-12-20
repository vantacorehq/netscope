//! Turns packet events into flows and attaches pid, comm and container id
//! from `/proc`. The proc data is read from the kernel, not invented.

use std::collections::HashMap;
use std::fs;
use std::hash::Hash;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use netscope_common::{proto_name, FlowKey, NetEvent, DIR_TX, FAMILY_V4};

#[derive(Clone, Debug)]
pub struct Flow {
    pub key: FlowKey,
    pub tx: u64,
    pub rx: u64,
    pub last_ms: u64,
    /// Port used to group this flow under its server-side service.
    /// Defaults to the remote endpoint and switches to the local port when
    /// a matching local listening socket is observed.
    pub service_port: u16,
    pub pid: u32,
    pub comm: String,
    pub container: String,
}

#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub flows: Vec<Flow>,
    pub events: u64,
    pub invalid_events: u64,
    pub drops: u64,
    pub bytes: u64,
}

const DEFAULT_MAX_FLOWS: usize = 100_000;
const DEFAULT_FLOW_TTL_MS: u64 = 5 * 60 * 1000;
const PRUNE_INTERVAL_MS: u64 = 5_000;

pub struct Table {
    flows: HashMap<FlowKey, Flow>,
    pub events: u64,
    pub invalid_events: u64,
    pub drops: u64,
    max_flows: usize,
    flow_ttl_ms: u64,
    last_prune_ms: u64,
}

impl Default for Table {
    fn default() -> Self {
        Self::with_limits(DEFAULT_MAX_FLOWS, DEFAULT_FLOW_TTL_MS)
    }
}

impl Table {
    /// Create a bounded flow table. A minimum capacity of one is enforced.
    pub fn with_limits(max_flows: usize, flow_ttl_ms: u64) -> Self {
        Self {
            flows: HashMap::new(),
            events: 0,
            invalid_events: 0,
            drops: 0,
            max_flows: max_flows.max(1),
            flow_ttl_ms,
            last_prune_ms: 0,
        }
    }
    pub fn ingest(&mut self, event: &NetEvent, now_ms: u64) {
        if !event.is_valid() {
            self.record_invalid_event();
            return;
        }
        self.events = self.events.saturating_add(1);
        let key = FlowKey::from_event(event);
        let flow = self.flows.entry(key).or_insert_with(|| Flow {
            key,
            tx: 0,
            rx: 0,
            last_ms: now_ms,
            service_port: key.rport,
            pid: 0,
            comm: String::new(),
            container: String::new(),
        });
        if event.dir == DIR_TX {
            flow.tx = flow.tx.saturating_add(u64::from(event.bytes));
        } else {
            flow.rx = flow.rx.saturating_add(u64::from(event.bytes));
        }
        flow.last_ms = flow.last_ms.max(now_ms);
        if self.flows.len() > self.max_flows
            || now_ms.saturating_sub(self.last_prune_ms) >= PRUNE_INTERVAL_MS
        {
            self.prune(now_ms);
        }
    }

    /// Expire idle flows and evict the oldest entries if the hard cap is exceeded.
    pub fn prune(&mut self, now_ms: u64) {
        if self.flows.len() <= self.max_flows
            && now_ms.saturating_sub(self.last_prune_ms) < PRUNE_INTERVAL_MS
        {
            return;
        }
        self.flows
            .retain(|_, flow| now_ms.saturating_sub(flow.last_ms) <= self.flow_ttl_ms);
        if self.flows.len() > self.max_flows {
            // Evict in batches on large tables. Removing only the single
            // overflow entry would sort ~100k flows again for every new flow
            // during a sustained connection churn burst.
            let batch = if self.max_flows >= 1_024 {
                (self.max_flows / 16).max(1)
            } else {
                0
            };
            let target_len = self.max_flows.saturating_sub(batch);
            let remove_count = self.flows.len().saturating_sub(target_len);
            let mut oldest: Vec<(FlowKey, u64)> = self
                .flows
                .iter()
                .map(|(key, flow)| (*key, flow.last_ms))
                .collect();
            if remove_count < oldest.len() {
                oldest.select_nth_unstable_by_key(remove_count - 1, |(key, last_ms)| {
                    (*last_ms, *key)
                });
            }
            for (key, _) in oldest.into_iter().take(remove_count) {
                self.flows.remove(&key);
            }
        }
        self.last_prune_ms = now_ms;
    }

    pub fn record_invalid_event(&mut self) {
        self.record_invalid_events(1);
    }

    /// Account for a batch of malformed ring-buffer records without repeated
    /// table-lock acquisitions. The counter is monotonic and saturating.
    pub fn record_invalid_events(&mut self, count: u64) {
        self.invalid_events = self.invalid_events.saturating_add(count);
    }

    pub fn set_drops(&mut self, drops: u64) {
        self.drops = drops;
    }

    pub fn enrich(&mut self, owners: &[SocketOwner]) {
        // Exact tuple matches are indexed once, avoiding a full owner scan for
        // every flow. Listening sockets are indexed separately because their
        // remote tuple is a wildcard and must be matched as a fallback.
        let mut exact = HashMap::<FlowKey, &SocketOwner>::with_capacity(owners.len());
        let mut local_listeners =
            HashMap::<(u8, u8, u16, [u8; 16]), &SocketOwner>::with_capacity(owners.len());
        let mut wildcard_listeners =
            HashMap::<(u8, u8, u16), &SocketOwner>::with_capacity(owners.len());
        for owner in owners {
            insert_preferred(&mut exact, owner.key, owner);
            if owner.key.remote == [0; 16] && owner.key.rport == 0 {
                if owner.key.local == [0; 16] {
                    insert_preferred(
                        &mut wildcard_listeners,
                        (owner.key.proto, owner.key.family, owner.key.lport),
                        owner,
                    );
                } else {
                    insert_preferred(
                        &mut local_listeners,
                        (
                            owner.key.proto,
                            owner.key.family,
                            owner.key.lport,
                            owner.key.local,
                        ),
                        owner,
                    );
                }
            }
        }

        for flow in self.flows.values_mut() {
            let local_listener = local_listeners
                .get(&(
                    flow.key.proto,
                    flow.key.family,
                    flow.key.lport,
                    flow.key.local,
                ))
                .copied()
                .or_else(|| {
                    wildcard_listeners
                        .get(&(flow.key.proto, flow.key.family, flow.key.lport))
                        .copied()
                });
            let owner = exact.get(&flow.key).copied().or(local_listener);
            if let Some(owner) = owner {
                flow.pid = owner.pid;
                flow.comm.clone_from(&owner.comm);
                flow.container.clone_from(&owner.container);
            } else {
                // Ownership is a live /proc observation, not a permanent
                // property of a 5-minute flow. Clear stale attribution when
                // the socket disappears or its inode is no longer visible.
                flow.pid = 0;
                flow.comm.clear();
                flow.container.clear();
            }
            // Remember the local service endpoint once a listener is seen.
            // Keep that classification if the listener closes before the
            // flow's normal expiry; otherwise inbound services appear under
            // the client's ephemeral source port.
            if local_listener.is_some() {
                flow.service_port = flow.key.lport;
            }
        }
    }

    pub fn snapshot(&self) -> Snapshot {
        let mut flows: Vec<Flow> = self.flows.values().cloned().collect();
        flows.sort_by(|a, b| {
            b.tx.saturating_add(b.rx)
                .cmp(&a.tx.saturating_add(a.rx))
                .then(a.key.cmp(&b.key))
        });
        let bytes = flows.iter().fold(0u64, |acc, flow| {
            acc.saturating_add(flow.tx).saturating_add(flow.rx)
        });
        Snapshot {
            flows,
            events: self.events,
            invalid_events: self.invalid_events,
            drops: self.drops,
            bytes,
        }
    }
}

/// Choose a stable representative when a socket is shared by multiple
/// processes (for example after fork or descriptor passing). Process-directory
/// iteration order is not stable, so first-seen attribution could fluctuate.
fn insert_preferred<'a, K: Eq + Hash>(
    index: &mut HashMap<K, &'a SocketOwner>,
    key: K,
    candidate: &'a SocketOwner,
) {
    use std::collections::hash_map::Entry;

    match index.entry(key) {
        Entry::Vacant(entry) => {
            entry.insert(candidate);
        }
        Entry::Occupied(mut entry) => {
            let current = *entry.get();
            let candidate_key = (
                candidate.pid,
                candidate.comm.as_str(),
                candidate.container.as_str(),
            );
            let current_key = (
                current.pid,
                current.comm.as_str(),
                current.container.as_str(),
            );
            if candidate_key < current_key {
                entry.insert(candidate);
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct SocketOwner {
    pub key: FlowKey,
    pub pid: u32,
    pub comm: String,
    pub container: String,
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Read `/proc/net/tcp`, `/proc/net/udp` and the v6 files, then join them to
/// `/proc/<pid>/fd` socket inodes and `/proc/<pid>/cgroup`.
fn read_socket_table(net_root: &Path) -> HashMap<u64, FlowKey> {
    let mut inodes = HashMap::new();
    for (name, proto, family) in [
        ("tcp", netscope_common::PROTO_TCP, FAMILY_V4),
        ("udp", netscope_common::PROTO_UDP, FAMILY_V4),
        (
            "tcp6",
            netscope_common::PROTO_TCP,
            netscope_common::FAMILY_V6,
        ),
        (
            "udp6",
            netscope_common::PROTO_UDP,
            netscope_common::FAMILY_V6,
        ),
    ] {
        let path = net_root.join(name);
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        inodes.extend(parse_proc_net(&text, proto, family));
    }
    inodes
}

/// Read socket tables from each distinct network namespace before joining
/// socket inodes to process file descriptors. The global proc/net path is
/// only an alias for the caller's network namespace; using it globally
/// silently loses attribution for containers in separate namespaces.
pub fn read_socket_owners(proc_root: &Path) -> Vec<SocketOwner> {
    let fallback_inodes = read_socket_table(&proc_root.join("net"));
    let mut namespace_inodes: HashMap<u64, HashMap<u64, FlowKey>> = HashMap::new();
    let mut owners = Vec::new();
    let Ok(entries) = fs::read_dir(proc_root) else {
        return owners;
    };
    for entry in entries.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let process_path = entry.path();
        // Cache by network-namespace inode so containers with many processes
        // only require one read of each namespace's socket tables.
        let inodes = match fs::metadata(process_path.join("ns/net")) {
            Ok(namespace) => namespace_inodes
                .entry(namespace.ino())
                .or_insert_with(|| read_socket_table(&process_path.join("net"))),
            Err(_) => &fallback_inodes,
        };
        let fd_dir = process_path.join("fd");
        let Ok(fds) = fs::read_dir(&fd_dir) else {
            continue;
        };
        let comm = fs::read_to_string(entry.path().join("comm"))
            .unwrap_or_default()
            .trim()
            .to_string();
        let cgroup = fs::read_to_string(entry.path().join("cgroup")).unwrap_or_default();
        let container = container_id(&cgroup).unwrap_or_default();
        for fd in fds.flatten() {
            let Ok(link) = fs::read_link(fd.path()) else {
                continue;
            };
            let link = link.to_string_lossy();
            let Some(inode) = socket_inode(&link) else {
                continue;
            };
            let Some(key) = inodes.get(&inode).copied() else {
                continue;
            };
            owners.push(SocketOwner {
                key,
                pid,
                comm: comm.clone(),
                container: container.clone(),
            });
        }
    }
    owners
}

pub fn parse_proc_net(text: &str, proto: u8, family: u8) -> HashMap<u64, FlowKey> {
    let mut out = HashMap::new();
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let Some((local, lport)) = parse_proc_addr(cols[1], family) else {
            continue;
        };
        let Some((remote, rport)) = parse_proc_addr(cols[2], family) else {
            continue;
        };
        let Ok(inode) = cols[9].parse::<u64>() else {
            continue;
        };
        if inode == 0 {
            continue;
        }
        out.insert(
            inode,
            FlowKey {
                local,
                remote,
                lport,
                rport,
                proto,
                family,
            },
        );
    }
    out
}

fn parse_proc_addr(field: &str, family: u8) -> Option<([u8; 16], u16)> {
    let (addr, port) = field.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let mut out = [0u8; 16];
    if family == FAMILY_V4 {
        if addr.len() != 8 {
            return None;
        }
        let raw = u32::from_str_radix(addr, 16).ok()?;
        // The kernel prints the address little-endian.
        out[..4].copy_from_slice(&raw.to_le_bytes());
    } else {
        if addr.len() != 32 {
            return None;
        }
        let bytes = hex_decode(addr)?;
        // Four little-endian words.
        for word in 0..4 {
            let chunk = &bytes[word * 4..word * 4 + 4];
            let value = u32::from_le_bytes(chunk.try_into().ok()?);
            out[word * 4..word * 4 + 4].copy_from_slice(&value.to_be_bytes());
        }
    }
    Some((out, port))
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_val(bytes[i])?;
        let lo = hex_val(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

pub fn socket_inode(link: &str) -> Option<u64> {
    let rest = link.strip_prefix("socket:[")?.strip_suffix(']')?;
    rest.parse().ok()
}

/// Docker and containerd put a hex id in the cgroup path.
pub fn container_id(cgroup: &str) -> Option<String> {
    for token in cgroup.split(|c: char| !c.is_ascii_hexdigit() && c != '-') {
        let id = token.trim_start_matches('-');
        if id.len() >= 12 && id.chars().all(|c| c.is_ascii_hexdigit()) {
            // systemd unit names look like docker-<id>.scope, which splits
            // into "docker" and the id. A bare long hex run is the id.
            if id.len() == 12 || id.len() == 64 {
                return Some(id.to_string());
            }
        }
    }
    // Also accept docker-<64hex> when the dash stayed attached.
    for token in cgroup.split(|c: char| c == '/' || c.is_whitespace()) {
        if let Some(id) = token.strip_prefix("docker-") {
            let id = id.trim_end_matches(".scope");
            if (id.len() == 12 || id.len() == 64) && id.chars().all(|c| c.is_ascii_hexdigit()) {
                return Some(id.to_string());
            }
        }
    }
    None
}

pub fn format_addr(family: u8, addr: &[u8; 16]) -> String {
    if family == FAMILY_V4 {
        Ipv4Addr::new(addr[0], addr[1], addr[2], addr[3]).to_string()
    } else {
        let mut octets = [0u8; 16];
        octets.copy_from_slice(addr);
        Ipv6Addr::from(octets).to_string()
    }
}

pub fn service_label(flow: &Flow) -> String {
    format!(
        "{}/{}",
        proto_name(flow.key.proto).to_ascii_uppercase(),
        flow.service_port
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use netscope_common::{DIR_RX, DIR_TX, FAMILY_V4, PROTO_TCP};
    use std::time::Instant;

    fn v4_event(
        dir: u8,
        sip: [u8; 4],
        sport: u16,
        dip: [u8; 4],
        dport: u16,
        bytes: u32,
    ) -> NetEvent {
        let mut ev = NetEvent::zero();
        ev.saddr[..4].copy_from_slice(&sip);
        ev.daddr[..4].copy_from_slice(&dip);
        ev.sport = sport;
        ev.dport = dport;
        ev.bytes = bytes;
        ev.proto = PROTO_TCP;
        ev.dir = dir;
        ev.family = FAMILY_V4;
        ev
    }

    #[test]
    fn public_ingest_rejects_invalid_abi_records_without_creating_flows() {
        let mut table = Table::default();
        table.ingest(&NetEvent::zero(), 1);
        let snapshot = table.snapshot();
        assert_eq!(snapshot.events, 0);
        assert_eq!(snapshot.invalid_events, 1);
        assert!(snapshot.flows.is_empty());
    }

    #[test]
    fn flow_counters_and_snapshot_byte_totals_saturate_without_wrapping() {
        let mut table = Table::default();
        let event = v4_event(DIR_TX, [10, 0, 0, 1], 12_345, [1, 1, 1, 1], 443, u32::MAX);
        table.ingest(&event, 1);
        let flow = table.flows.values_mut().next().unwrap();
        flow.tx = u64::MAX - 1;
        flow.rx = u64::MAX;
        table.events = u64::MAX;
        table.ingest(&event, 2);

        let snapshot = table.snapshot();
        assert_eq!(snapshot.events, u64::MAX);
        assert_eq!(snapshot.flows[0].tx, u64::MAX);
        assert_eq!(snapshot.flows[0].rx, u64::MAX);
        assert_eq!(snapshot.bytes, u64::MAX);
    }

    #[test]
    fn malformed_event_counter_saturates_for_single_and_batched_updates() {
        let mut table = Table::default();
        table.record_invalid_event();
        table.record_invalid_events(7);
        assert_eq!(table.snapshot().invalid_events, 8);
        table.invalid_events = u64::MAX - 2;
        table.record_invalid_events(9);
        assert_eq!(table.snapshot().invalid_events, u64::MAX);
    }

    #[test]
    fn tx_and_rx_share_one_flow() {
        let mut table = Table::default();
        table.ingest(
            &v4_event(DIR_TX, [10, 0, 0, 2], 40000, [1, 2, 3, 4], 443, 100),
            1,
        );
        table.ingest(
            &v4_event(DIR_RX, [1, 2, 3, 4], 443, [10, 0, 0, 2], 40000, 40),
            2,
        );
        let snap = table.snapshot();
        assert_eq!(snap.flows.len(), 1);
        assert_eq!(snap.flows[0].tx, 100);
        assert_eq!(snap.flows[0].rx, 40);
        assert_eq!(snap.bytes, 140);
        assert_eq!(snap.flows[0].key.lport, 40000);
        assert_eq!(snap.flows[0].key.rport, 443);
    }

    #[test]
    fn idle_flows_expire_and_capacity_evicts_oldest() {
        let mut table = Table::with_limits(2, 10);
        table.ingest(
            &v4_event(DIR_TX, [10, 0, 0, 1], 1001, [1, 1, 1, 1], 80, 10),
            100,
        );
        table.ingest(
            &v4_event(DIR_TX, [10, 0, 0, 1], 1002, [1, 1, 1, 1], 80, 10),
            101,
        );
        table.ingest(
            &v4_event(DIR_TX, [10, 0, 0, 1], 1003, [1, 1, 1, 1], 80, 10),
            102,
        );
        let snapshot = table.snapshot();
        assert_eq!(snapshot.flows.len(), 2);
        assert!(!snapshot.flows.iter().any(|flow| flow.key.lport == 1001));
        assert!(snapshot.flows.iter().any(|flow| flow.key.lport == 1002));
        assert!(snapshot.flows.iter().any(|flow| flow.key.lport == 1003));

        table.prune(6_000);
        assert!(table.snapshot().flows.is_empty());
    }

    #[test]
    fn equal_age_eviction_and_snapshot_order_are_deterministic() {
        let mut table = Table::with_limits(2, u64::MAX);
        for port in [1003, 1001, 1002] {
            table.ingest(
                &v4_event(DIR_TX, [10, 0, 0, 1], port, [1, 1, 1, 1], 80, 1),
                10,
            );
        }

        let snapshot = table.snapshot();
        let ports: Vec<u16> = snapshot.flows.iter().map(|flow| flow.key.lport).collect();
        assert_eq!(ports, vec![1002, 1003]);
    }

    #[test]
    fn large_flow_table_evicts_old_entries_in_batches_under_churn() {
        let mut table = Table::with_limits(1_024, u64::MAX);
        for i in 0..1_100u32 {
            let event = v4_event(
                DIR_TX,
                [10, 0, 0, 1],
                1_000 + i as u16,
                [192, 0, (i / 256) as u8, (i % 256) as u8],
                443,
                1,
            );
            table.ingest(&event, i as u64 + 1);
        }

        assert!(table.flows.len() <= 1_024);
        assert!(table.flows.len() < 1_024);
        assert!(!table.flows.values().any(|flow| flow.key.lport == 1_000));
        assert!(table.flows.values().any(|flow| flow.key.lport == 2_099));
    }

    #[test]
    fn snapshot_sort_handles_saturated_byte_counters() {
        let mut table = Table::default();
        let event = v4_event(DIR_TX, [10, 0, 0, 1], 1001, [1, 1, 1, 1], 80, u32::MAX);
        table.ingest(&event, 1);
        let key = FlowKey::from_event(&event);
        let flow = table.flows.get_mut(&key).unwrap();
        flow.tx = u64::MAX;
        flow.rx = u64::MAX;
        assert_eq!(table.snapshot().flows[0].tx, u64::MAX);
    }

    #[test]
    fn proc_net_tcp_little_endian_address() {
        let text = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 04030201:01BB 01 00000000:00000000 00:00000000 00000000     0        0 42 1 0000000000000000 20 4 30 10 -1
";
        let map = parse_proc_net(text, PROTO_TCP, FAMILY_V4);
        let key = map.get(&42).unwrap();
        assert_eq!(&key.local[..4], &[127, 0, 0, 1]);
        assert_eq!(key.lport, 0x1F90);
        assert_eq!(&key.remote[..4], &[1, 2, 3, 4]);
        assert_eq!(key.rport, 443);
    }

    #[test]
    fn listening_socket_matches_established_flow() {
        let mut table = Table::default();
        table.ingest(
            &v4_event(DIR_RX, [1, 2, 3, 4], 50000, [127, 0, 0, 1], 8080, 20),
            1,
        );
        let mut local = [0u8; 16];
        local[..4].copy_from_slice(&[127, 0, 0, 1]);
        table.enrich(&[SocketOwner {
            key: FlowKey {
                local,
                remote: [0; 16],
                lport: 8080,
                rport: 0,
                proto: PROTO_TCP,
                family: FAMILY_V4,
            },
            pid: 7,
            comm: "app".into(),
            container: String::new(),
        }]);
        let snap = table.snapshot();
        assert_eq!(snap.flows[0].pid, 7);
        assert_eq!(snap.flows[0].comm, "app");
    }

    #[test]
    fn enrichment_clears_stale_process_identity_when_socket_owner_disappears() {
        let mut table = Table::default();
        let event = v4_event(DIR_TX, [10, 0, 0, 2], 40000, [1, 2, 3, 4], 443, 100);
        table.ingest(&event, 1);
        let key = FlowKey::from_event(&event);
        table.enrich(&[SocketOwner {
            key,
            pid: 4242,
            comm: "old-worker".into(),
            container: "abcdef012345".into(),
        }]);
        assert_eq!(table.snapshot().flows[0].pid, 4242);

        table.enrich(&[]);
        let flow = &table.snapshot().flows[0];
        assert_eq!(flow.pid, 0);
        assert!(flow.comm.is_empty());
        assert!(flow.container.is_empty());
    }

    #[test]
    fn shared_socket_attribution_is_independent_of_proc_enumeration_order() {
        let mut table = Table::default();
        table.ingest(
            &v4_event(DIR_TX, [10, 0, 0, 2], 40000, [1, 2, 3, 4], 443, 100),
            1,
        );
        let key = table.snapshot().flows[0].key;
        let owners = [
            SocketOwner {
                key,
                pid: 900,
                comm: "worker-z".into(),
                container: "container-z".into(),
            },
            SocketOwner {
                key,
                pid: 120,
                comm: "worker-a".into(),
                container: "container-a".into(),
            },
        ];

        let mut forward = Table::default();
        forward.ingest(
            &v4_event(DIR_TX, [10, 0, 0, 2], 40000, [1, 2, 3, 4], 443, 100),
            1,
        );
        forward.enrich(&owners);

        let mut reverse = Table::default();
        reverse.ingest(
            &v4_event(DIR_TX, [10, 0, 0, 2], 40000, [1, 2, 3, 4], 443, 100),
            1,
        );
        reverse.enrich(&[owners[1].clone(), owners[0].clone()]);

        let forward_snapshot = forward.snapshot();
        let reverse_snapshot = reverse.snapshot();
        let forward = &forward_snapshot.flows[0];
        let reverse = &reverse_snapshot.flows[0];
        assert_eq!(forward.pid, 120);
        assert_eq!(forward.pid, reverse.pid);
        assert_eq!(forward.comm, reverse.comm);
        assert_eq!(forward.container, reverse.container);
    }

    #[test]
    fn local_listener_takes_priority_over_wildcard_listener() {
        let mut table = Table::default();
        table.ingest(
            &v4_event(DIR_RX, [198, 51, 100, 9], 50000, [10, 0, 0, 7], 8080, 20),
            1,
        );
        let local = table.snapshot().flows[0].key;
        let wildcard = SocketOwner {
            key: FlowKey {
                local: [0; 16],
                remote: [0; 16],
                lport: 8080,
                rport: 0,
                proto: PROTO_TCP,
                family: FAMILY_V4,
            },
            pid: 11,
            comm: "wildcard".into(),
            container: String::new(),
        };
        let local_listener = SocketOwner {
            key: FlowKey {
                local: local.local,
                remote: [0; 16],
                lport: local.lport,
                rport: 0,
                proto: local.proto,
                family: local.family,
            },
            pid: 22,
            comm: "local-listener".into(),
            container: String::new(),
        };

        table.enrich(&[wildcard, local_listener]);
        let snapshot = table.snapshot();
        assert_eq!(snapshot.flows[0].pid, 22);
        assert_eq!(snapshot.flows[0].comm, "local-listener");
    }

    #[test]
    fn exact_socket_owner_takes_priority_over_wildcard_listener() {
        let mut table = Table::default();
        table.ingest(
            &v4_event(DIR_RX, [198, 51, 100, 9], 50000, [10, 0, 0, 7], 8080, 20),
            1,
        );
        let flow_key = table.snapshot().flows[0].key;
        let wildcard = SocketOwner {
            key: FlowKey {
                local: [0; 16],
                remote: [0; 16],
                lport: 8080,
                rport: 0,
                proto: PROTO_TCP,
                family: FAMILY_V4,
            },
            pid: 11,
            comm: "wildcard".into(),
            container: String::new(),
        };
        let exact = SocketOwner {
            key: flow_key,
            pid: 22,
            comm: "exact".into(),
            container: String::new(),
        };

        // Put the wildcard first to prove that lookup priority is intentional,
        // not an accidental consequence of owner enumeration order.
        table.enrich(&[wildcard, exact]);
        let snapshot = table.snapshot();
        assert_eq!(snapshot.flows[0].pid, 22);
        assert_eq!(snapshot.flows[0].comm, "exact");
    }

    #[test]
    fn wildcard_listener_matches_flow_on_specific_local_address() {
        let mut table = Table::default();
        table.ingest(
            &v4_event(DIR_RX, [198, 51, 100, 9], 50000, [10, 0, 0, 7], 8080, 20),
            1,
        );
        table.enrich(&[SocketOwner {
            key: FlowKey {
                local: [0; 16],
                remote: [0; 16],
                lport: 8080,
                rport: 0,
                proto: PROTO_TCP,
                family: FAMILY_V4,
            },
            pid: 42,
            comm: "wildcard-server".into(),
            container: "container".into(),
        }]);
        let snap = table.snapshot();
        assert_eq!(snap.flows[0].pid, 42);
        assert_eq!(snap.flows[0].comm, "wildcard-server");
        assert_eq!(snap.flows[0].container, "container");
    }

    #[test]
    fn service_label_uses_local_port_for_inbound_listener_flows() {
        let mut table = Table::default();
        table.ingest(
            &v4_event(DIR_RX, [198, 51, 100, 9], 50000, [127, 0, 0, 1], 8080, 20),
            1,
        );
        let key = table.snapshot().flows[0].key;
        let mut local = [0u8; 16];
        local[..4].copy_from_slice(&[127, 0, 0, 1]);
        table.enrich(&[SocketOwner {
            key: FlowKey {
                local,
                remote: [0; 16],
                lport: 8080,
                rport: 0,
                proto: key.proto,
                family: key.family,
            },
            pid: 7,
            comm: "server".into(),
            container: String::new(),
        }]);

        let snapshot = table.snapshot();
        assert_eq!(service_label(&snapshot.flows[0]), "TCP/8080");
    }

    #[test]
    fn service_label_uses_remote_port_for_outbound_flows() {
        let mut table = Table::default();
        table.ingest(
            &v4_event(DIR_TX, [10, 0, 0, 2], 40000, [1, 2, 3, 4], 443, 20),
            1,
        );
        let snapshot = table.snapshot();
        assert_eq!(service_label(&snapshot.flows[0]), "TCP/443");
    }

    #[test]
    fn container_id_from_docker_cgroup() {
        let text = "0::/system.slice/docker-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.scope\n";
        assert_eq!(
            container_id(text).as_deref(),
            Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        );
        assert_eq!(container_id("0::/\n"), None);
    }

    #[test]
    fn socket_inode_link() {
        assert_eq!(socket_inode("socket:[99]"), Some(99));
        assert_eq!(socket_inode("anon_inode:[eventfd]"), None);
    }

    #[test]
    fn ingest_200k_events_stays_under_two_seconds() {
        let mut table = Table::default();
        let started = Instant::now();
        for i in 0..200_000u32 {
            let mut ev = v4_event(
                if i % 2 == 0 { DIR_TX } else { DIR_RX },
                [10, 0, 0, 1],
                1000 + (i % 64) as u16,
                [10, 1, 0, (i % 32) as u8],
                80,
                64,
            );
            if i % 2 == 1 {
                ev = v4_event(
                    DIR_RX,
                    [10, 1, 0, (i % 32) as u8],
                    80,
                    [10, 0, 0, 1],
                    1000 + (i % 64) as u16,
                    64,
                );
            }
            table.ingest(&ev, i as u64);
        }
        let elapsed = started.elapsed();
        let snap = table.snapshot();
        assert!(snap.events == 200_000);
        assert!(
            elapsed.as_secs_f64() < 2.0,
            "userspace ingest took {elapsed:?}"
        );
        eprintln!(
            "collector ingest {:.0} events/s",
            200_000.0 / elapsed.as_secs_f64()
        );
    }

    #[test]
    fn proc_net_tcp6_loopback() {
        // Kernel layout: four little-endian u32 words. ::1 is word3 = 0x00000001
        // printed as 01000000 in the last eight hex digits.
        let text = "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 7 1 0000000000000000 100 0 0 10 0
";
        let map = parse_proc_net(text, PROTO_TCP, netscope_common::FAMILY_V6);
        let key = map.get(&7).unwrap();
        assert_eq!(key.lport, 80);
        assert_eq!(key.rport, 0);
        assert_eq!(format_addr(key.family, &key.local), "::1");
    }

    #[test]
    fn socket_ownership_uses_the_process_network_namespace() {
        use std::os::unix::fs::symlink;

        let root = std::env::temp_dir().join(format!(
            "netscope-proc-netns-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let process = root.join("123");
        fs::create_dir_all(root.join("net")).unwrap();
        fs::create_dir_all(process.join("net")).unwrap();
        fs::create_dir_all(process.join("ns")).unwrap();
        fs::create_dir_all(process.join("fd")).unwrap();

        let row = |port: &str, inode: u64| {
            format!(
                "  sl local_address remote_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n   0: 0100007F:{port} 0200007F:0050 01 00000000:00000000 00:00000000 00000000 0 0 {inode} 1\n"
            )
        };
        fs::write(root.join("net/tcp"), row("0457", 101)).unwrap();
        fs::write(process.join("net/tcp"), row("08AE", 202)).unwrap();
        fs::write(process.join("ns/net"), "namespace marker").unwrap();
        fs::write(process.join("comm"), "container-worker\n").unwrap();
        fs::write(process.join("cgroup"), "0::/kubepods/container\n").unwrap();
        symlink("socket:[202]", process.join("fd/3")).unwrap();

        let owners = read_socket_owners(&root);
        assert_eq!(owners.len(), 1);
        assert_eq!(owners[0].pid, 123);
        assert_eq!(owners[0].key.lport, 2222);
        assert_eq!(owners[0].comm, "container-worker");

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn out_of_order_events_cannot_extend_flow_lifetime() {
        let mut table = Table::with_limits(8, 10);
        let event = v4_event(DIR_TX, [10, 0, 0, 1], 40_000, [1, 1, 1, 1], 443, 64);

        table.ingest(&event, 5_000);
        table.ingest(&event, 4_995);
        let snapshot = table.snapshot();
        assert_eq!(snapshot.flows.len(), 1);
        assert_eq!(snapshot.flows[0].last_ms, 5_000);

        // The first prune is due at the normal five-second maintenance
        // boundary. Reset that scheduler marker before the second prune so
        // the assertions isolate TTL semantics rather than scheduler timing.
        // TTL is inclusive: age == TTL remains, age > TTL expires.
        table.prune(5_010);
        assert_eq!(table.snapshot().flows.len(), 1);
        table.last_prune_ms = 0;
        table.prune(5_011);
        assert!(table.snapshot().flows.is_empty());
    }

    #[test]
    fn live_proc_net_parses() {
        let map = parse_proc_net(
            &fs::read_to_string("/proc/net/tcp").unwrap(),
            PROTO_TCP,
            FAMILY_V4,
        );
        assert!(map.len() > 0, "this kernel published no tcp table");
    }
}
