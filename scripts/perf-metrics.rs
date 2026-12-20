//! Standalone optimized driver. Built in a temporary directory by perf-metrics.mjs.
use std::{
    hint::black_box,
    io::{self, Write},
    time::Instant,
};

// Match the owned fields in src/controller.rs without bringing in an HTTP client.
#[allow(dead_code)]
mod controller {
    #[derive(Default)]
    pub struct Connections {
        pub upload: u64,
        pub download: u64,
        pub items: Vec<Connection>,
        pub memory: Option<u64>,
    }
    pub struct Connection {
        pub id: String,
        pub host: String,
        pub host_reported: bool,
        pub sniff_host: Option<Box<str>>,
        pub ip_reported: bool,
        pub network: String,
        pub kind: String,
        pub source: String,
        pub destination: String,
        pub destination_port: Option<u16>,
        pub rule: String,
        pub rule_payload: String,
        pub chains: Vec<String>,
        pub process: String,
        pub process_path: String,
        pub upload: u64,
        pub download: u64,
        pub start: String,
    }
}

#[allow(dead_code)]
#[path = "../src/metrics.rs"]
mod metrics;
use controller::{Connection, Connections};
use metrics::Metrics;

const TICKS: u64 = 7200;
const ROWS: u64 = 1000;
const UPDATES: u64 = 20;

fn traffic() {
    let mut up = 0;
    let mut down = 0;
    let inputs: Vec<_> = (0..=TICKS)
        .map(|i| {
            up += i % 131 * 5;
            down += i % 463 * 5;
            Connections {
                upload: up,
                download: down,
                ..Default::default()
            }
        })
        .collect();
    let mut m = Metrics::default();
    let start = Instant::now();
    for (i, input) in black_box(inputs).into_iter().enumerate() {
        m.observe(i as u64 * 1000, input);
    }
    let ns = start.elapsed().as_nanos();
    println!(
        "append {ns} {} {}",
        TICKS + 1,
        m.up + m.down + m.live().upload + m.live().download
    );

    for (name, seconds, width, repeats) in [
        ("raw60", 60, usize::MAX, 4096),
        ("mixed3600", 3600, usize::MAX, 128),
        ("width360", 3600, 360, 128),
    ] {
        let mut sum = 0;
        let start = Instant::now();
        for i in 0..repeats {
            let points = black_box(m.series(black_box(seconds), width));
            let p = points[i % points.len()];
            sum += p.timestamp_ms + p.up + p.down;
        }
        let ns = start.elapsed().as_nanos();
        // Outside timing, include every numeric field in an ordered fingerprint.
        let points = m.series(seconds, width);
        let mut hash = 0u32;
        for p in &points {
            for value in [p.timestamp_ms, p.up, p.down] {
                mix(&mut hash, value);
            }
        }
        println!("{name} {ns} {repeats} {sum}:{}:{hash}", points.len());
    }
}

fn mix(hash: &mut u32, n: u64) {
    *hash = hash.wrapping_mul(16777619) ^ n as u32;
}

fn snapshot(t: u64, churn: u64, reorder: bool) -> Connections {
    let mut input = Connections::default();
    input.items.reserve(ROWS as usize);
    for i in 0..ROWS {
        let slot = if reorder {
            (i * (t * 10 + 1) + t * 137) % ROWS
        } else {
            i
        };
        let id = t * churn + slot;
        let upload = (id % 97 + 1) * (100 + t);
        let download = (id % 163 + 1) * (300 + t);
        input.upload += upload;
        input.download += download;
        input.items.push(Connection {
            id: format!("00000000-0000-4000-8000-{id:012}"),
            host: format!("node-{id}.invalid"),
            host_reported: true,
            sniff_host: None,
            ip_reported: true,
            network: "tcp".into(),
            kind: "HTTP".into(),
            source: format!("127.0.0.1:{}", 10000 + id),
            destination: "192.0.2.1:443".into(),
            destination_port: Some(443),
            rule: "DomainSuffix".into(),
            rule_payload: "invalid".into(),
            chains: vec!["DIRECT".into()],
            process: "synthetic".into(),
            process_path: "/demo/synthetic".into(),
            upload,
            download,
            start: "2026-01-01T00:00:00Z".into(),
        });
    }
    input
}

fn fingerprint(m: &Metrics, hash: &mut u32) {
    for n in [
        m.live().upload,
        m.live().download,
        m.live().items.len() as u64,
        m.history.len() as u64,
    ] {
        mix(hash, n);
    }
    for row in m.live().items.iter().chain(&m.history) {
        for n in [row.id[24..].parse().unwrap(), row.upload, row.download] {
            mix(hash, n);
        }
    }
    for row in &m.live().items {
        let (up, down) = m.speed(&row.id);
        mix(hash, up);
        mix(hash, down);
    }
}

fn connections(name: &str, churn: u64, reorder: bool, verify: bool) {
    let mut m = Metrics::default();
    m.observe(0, snapshot(0, churn, reorder));
    let inputs: Vec<_> = (1..=UPDATES).map(|t| snapshot(t, churn, reorder)).collect();
    let mut hash = 0;
    let start = Instant::now();
    for (i, rows) in black_box(inputs).into_iter().enumerate() {
        m.observe((i as u64 + 1) * 1000, rows);
        if verify {
            fingerprint(&m, &mut hash);
        }
    }
    let ns = start.elapsed().as_nanos();
    if !verify {
        fingerprint(&m, &mut hash);
    }
    println!("{name} {ns} {UPDATES} {hash}");
}

fn run(verify: bool) {
    traffic();
    connections("stable", 0, false, verify);
    connections("churn", 100, false, verify);
    connections("reordered", 100, true, verify);
    connections("replace", ROWS, false, verify);

    // Diagnostic only: releasing the same volume of owned input, without merging.
    let inputs: Vec<_> = (1..=UPDATES).map(|t| snapshot(t, 0, false)).collect();
    let start = Instant::now();
    drop(black_box(inputs));
    println!("drop {} {UPDATES} -", start.elapsed().as_nanos());
}

fn main() -> io::Result<()> {
    for command in io::stdin().lines() {
        run(command? == "verify");
        println!("done");
        io::stdout().flush()?;
    }
    Ok(())
}
