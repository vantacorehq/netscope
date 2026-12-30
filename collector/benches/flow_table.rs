use netscope_collector::Table;
use netscope_common::{NetEvent, DIR_TX, FAMILY_V4, PROTO_TCP};
use std::hint::black_box;
use std::time::{Duration, Instant};

const EVENTS: usize = 100_000;
const DISTINCT_FLOWS: usize = 20_000;
const ROUNDS: usize = 31;

fn event(index: usize) -> NetEvent {
    let mut value = NetEvent::zero();
    let id = (index % DISTINCT_FLOWS) as u32;
    value.saddr[..4].copy_from_slice(&[10, (id >> 16) as u8, (id >> 8) as u8, id as u8]);
    value.daddr[..4].copy_from_slice(&[1, 1, 1, 1]);
    value.sport = 10_000 + (id % 50_000) as u16;
    value.dport = 443;
    value.bytes = 96;
    value.proto = PROTO_TCP;
    value.dir = DIR_TX;
    value.family = FAMILY_V4;
    value
}

fn percentile(samples: &mut [Duration], p: usize) -> Duration {
    samples.sort_unstable();
    samples[((samples.len() - 1) * p).div_ceil(100)]
}

fn main() {
    let mut ingest_samples = Vec::with_capacity(ROUNDS);
    for _ in 0..ROUNDS {
        let mut table = Table::with_limits(DISTINCT_FLOWS, 300_000);
        let started = Instant::now();
        for index in 0..EVENTS {
            table.ingest(&event(index), 1_000);
        }
        let elapsed = started.elapsed();
        assert_eq!(table.events, EVENTS as u64);
        assert_eq!(table.snapshot().flows.len(), DISTINCT_FLOWS);
        ingest_samples.push(elapsed);
        black_box(table);
    }
    let mut ingest_sorted = ingest_samples.clone();
    let ingest_p50 = percentile(&mut ingest_sorted, 50);
    let ingest_p99 = percentile(&mut ingest_sorted, 99);

    let mut snapshot_samples = Vec::with_capacity(ROUNDS);
    for _ in 0..ROUNDS {
        let mut table = Table::with_limits(DISTINCT_FLOWS, 300_000);
        for index in 0..EVENTS {
            table.ingest(&event(index), 1_000);
        }
        let started = Instant::now();
        let snapshot = table.snapshot();
        snapshot_samples.push(started.elapsed());
        black_box(snapshot);
    }
    let mut snapshot_sorted = snapshot_samples.clone();
    let snapshot_p50 = percentile(&mut snapshot_sorted, 50);
    let snapshot_p99 = percentile(&mut snapshot_sorted, 99);

    println!("netscope-collector benchmark: rounds={ROUNDS} events_per_round={EVENTS} distinct_flows={DISTINCT_FLOWS}");
    println!(
        "ingest: throughput_p50={:.0} events/s latency_p50={:.2} ns/event latency_p99={:.2} ns/event",
        EVENTS as f64 / ingest_p50.as_secs_f64(),
        ingest_p50.as_secs_f64() * 1e9 / EVENTS as f64,
        ingest_p99.as_secs_f64() * 1e9 / EVENTS as f64,
    );
    println!(
        "snapshot: throughput_p50={:.0} snapshots/s latency_p50={:.3} ms latency_p99={:.3} ms",
        1.0 / snapshot_p50.as_secs_f64(),
        snapshot_p50.as_secs_f64() * 1e3,
        snapshot_p99.as_secs_f64() * 1e3,
    );
    println!("scope=in-memory HashMap flow aggregation; no kernel attach or packet generation");
}
