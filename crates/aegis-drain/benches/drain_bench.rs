use std::hint::black_box;

use aegis_core::config::DrainConfig;
use aegis_drain::DrainMiner;
use criterion::{Criterion, Throughput, criterion_group, criterion_main};

fn sample_corpus() -> Vec<String> {
    let patterns = [
        "2026-12-04T10:15:30Z INFO request completed method=GET path=/api/v1/orders status=200 latency=14ms client=10.0.0.15",
        "2026-12-04T10:15:31Z INFO user authenticated id=550e8400-e29b-41d4-a716-446655440000 ip=192.168.1.20",
        "2026-12-04T10:15:32Z WARN cache miss key=0xdeadbeef01 bucket=42 fallback=db",
        "2026-12-04T10:15:33Z ERROR upstream connection timeout host=10.20.30.40:5432 retry=3 elapsed=2005ms",
        "2026-12-04T10:15:34Z INFO background worker flushed batch=512 queue=emails took=88ms",
        "2026-12-04T10:15:35Z WARN slow sql query rows=1200 duration=410ms path=/app/queries/report.sql",
        "2026-12-04T10:15:36Z INFO health check passed status=200 rss=22MB cpu=1.4%",
        "2026-12-04T10:15:37Z ERROR tls handshake failed peer=172.16.0.99:443 reason=eof",
    ];
    let mut lines = Vec::with_capacity(10_000);
    for i in 0..10_000usize {
        let base = patterns[i % patterns.len()];
        lines.push(base.replace("14ms", &format!("{}ms", 10 + (i % 90))));
    }
    lines
}

fn bench_drain_throughput(c: &mut Criterion) {
    let lines = sample_corpus();
    let mut group = c.benchmark_group("aegis_drain_throughput");
    group.throughput(Throughput::Elements(lines.len() as u64));

    group.bench_function("ingest_ref_10k_lines", |b| {
        let mut miner = DrainMiner::new(DrainConfig::default());
        for l in &lines[..64] {
            let _ = miner.ingest_ref(l);
        }
        b.iter(|| {
            let mut total = 0u64;
            for line in &lines {
                let m = miner.ingest_ref(black_box(line));
                total = total.wrapping_add(m.cluster_id);
            }
            black_box(total)
        });
    });

    group.bench_function("ingest_owned_10k_lines", |b| {
        let mut miner = DrainMiner::new(DrainConfig::default());
        for l in &lines[..64] {
            let _ = miner.ingest(l);
        }
        b.iter(|| {
            let mut total = 0u64;
            for line in &lines {
                let m = miner.ingest(black_box(line));
                total = total.wrapping_add(m.cluster_id);
            }
            black_box(total)
        });
    });

    group.finish();
}

criterion_group!(benches, bench_drain_throughput);
criterion_main!(benches);
