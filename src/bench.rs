use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use bytes::Bytes;
use ed25519_dalek::SigningKey;
use quinn_udp::RecvMeta;
use rand::rngs::OsRng;
use tokio::sync::Semaphore;

use crate::macos_udp::{MAX_BATCH_SIZE, MacOsBatchUdpSocket, SocketTuningInfo, UdpStatsSnapshot};
use crate::quic::{JetQuicPool, MockTpuValidator, QuicPoolConfig};
use crate::txv1::{MAX_TX_V1_SIZE, TxV1Config, generate_v1_batch_parallel};

#[derive(Debug, Clone)]
pub struct BenchConfig {
    pub count: usize,
    pub tx_size: usize,
    pub endpoints: usize,
    pub validators: usize,
    pub fanout: usize,
    pub concurrency: usize,
    pub verify_sigs: bool,
    pub raw_syscall_datagrams: usize,
}

impl Default for BenchConfig {
    fn default() -> Self {
        Self {
            count: 5000,
            tx_size: MAX_TX_V1_SIZE,
            endpoints: 5,
            validators: 2,
            fanout: 1,
            concurrency: 256,
            verify_sigs: true,
            raw_syscall_datagrams: 16_384,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RawSyscallBenchReport {
    pub datagrams_target: usize,
    pub datagram_size: usize,
    pub single_sent: usize,
    pub single_syscalls: u64,
    pub single_elapsed: Duration,
    pub batch_sent: usize,
    pub batch_syscalls: u64,
    pub batch_elapsed: Duration,
    pub batch_datagrams_per_syscall: f64,
    pub syscall_reduction: f64,
    pub speedup: f64,
}

#[derive(Debug, Clone)]
pub struct QuicBenchReport {
    pub count: usize,
    pub tx_size: usize,
    pub endpoints: usize,
    pub validators: usize,
    pub fanout: usize,
    pub concurrency: usize,
    pub verify_sigs: bool,
    pub gen_elapsed: Duration,
    pub send_elapsed: Duration,
    pub e2e_elapsed: Duration,
    pub expected_deliveries: u64,
    pub valid_deliveries: u64,
    pub invalid_deliveries: u64,
    pub total_bytes_received: u64,
    pub unique_tps: f64,
    pub stream_tps: f64,
    pub payload_mbps: f64,
    pub udp_wire_mbps: f64,
    pub latency_p50_us: f64,
    pub latency_p95_us: f64,
    pub latency_p99_us: f64,
    pub sender_udp: UdpStatsSnapshot,
    pub receiver_udp: UdpStatsSnapshot,
    pub socket_tuning: Option<SocketTuningInfo>,
    pub raw_syscall: RawSyscallBenchReport,
}

/// Direct apples-to-apples benchmark of macOS `sendmsg_x` (batch 64) vs standard POSIX `sendmsg`
/// (1 datagram per syscall) on tuned 8 MiB loopback UDP sockets.
pub async fn run_raw_syscall_comparison(
    datagrams: usize,
    datagram_size: usize,
) -> Result<RawSyscallBenchReport> {
    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let sender = MacOsBatchUdpSocket::bind(bind_addr)?;
    let receiver = MacOsBatchUdpSocket::bind(bind_addr)?;
    let dst = receiver.bound_addr();

    let stop = Arc::new(AtomicBool::new(false));
    let drained = Arc::new(AtomicU64::new(0));
    let stop_bg = stop.clone();
    let drained_bg = drained.clone();
    let recv_bg = receiver.clone();

    // Drain receiver socket continuously in a dedicated OS thread so loopback buffers stay clear.
    let drainer = std::thread::spawn(move || {
        let mut storage = vec![vec![0u8; 2048]; MAX_BATCH_SIZE];
        let mut metas = vec![RecvMeta::default(); MAX_BATCH_SIZE];
        while !stop_bg.load(Ordering::Relaxed) {
            let mut slices: Vec<IoSliceMut<'_>> = storage
                .iter_mut()
                .map(|b| IoSliceMut::new(b.as_mut_slice()))
                .collect();
            match recv_bg.recv_batch_x(&mut slices, &mut metas) {
                Ok(n) if n > 0 => {
                    drained_bg.fetch_add(n as u64, Ordering::Relaxed);
                }
                Ok(_) => std::thread::yield_now(),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::yield_now();
                }
                Err(_) => break,
            }
        }
    });

    let pkt = vec![0xab_u8; datagram_size];
    let payload_refs: Vec<&[u8]> = vec![pkt.as_slice(); datagrams];

    // 1. Baseline: single POSIX sendmsg (1 datagram per syscall).
    let single_start = Instant::now();
    let mut single_sent = 0usize;
    let mut single_syscalls = 0u64;
    while single_sent < datagrams {
        let (s, calls) = sender.send_datagrams_single_sendmsg(dst, &payload_refs[single_sent..])?;
        single_sent += s;
        single_syscalls += calls;
        if s == 0 {
            tokio::task::yield_now().await;
        }
    }
    let single_elapsed = single_start.elapsed();

    // Brief yield to let loopback drain before batch test.
    tokio::time::sleep(Duration::from_millis(5)).await;
    sender.stats().reset();

    // 2. Darwin batched sendmsg_x (up to 64 datagrams per syscall).
    let batch_start = Instant::now();
    let mut batch_sent = 0usize;
    while batch_sent < datagrams {
        match sender.send_datagrams_batch_x(dst, &payload_refs[batch_sent..]) {
            Ok(s) if s > 0 => {
                batch_sent += s;
            }
            Ok(_) => tokio::task::yield_now().await,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                tokio::task::yield_now().await;
            }
            Err(e) => return Err(e.into()),
        }
    }
    let batch_elapsed = batch_start.elapsed();
    let batch_stats = sender.stats().snapshot();

    stop.store(true, Ordering::Relaxed);
    let _ = drainer.join();

    let batch_syscalls = batch_stats.sendmsg_x_calls.max(1);
    let syscall_reduction = single_syscalls as f64 / batch_syscalls as f64;
    let speedup = single_elapsed.as_secs_f64() / batch_elapsed.as_secs_f64().max(1e-9);

    Ok(RawSyscallBenchReport {
        datagrams_target: datagrams,
        datagram_size,
        single_sent,
        single_syscalls,
        single_elapsed,
        batch_sent,
        batch_syscalls,
        batch_elapsed,
        batch_datagrams_per_syscall: batch_stats.datagrams_per_syscall(),
        syscall_reduction,
        speedup,
    })
}

/// Full local benchmark:
/// 1. Parallel 4,096-byte `txv1` generation & Ed25519 signing
/// 2. Direct `sendmsg_x` vs single `sendmsg` syscall comparison
/// 3. Full QUIC + TLS 1.3 + `sendmsg_x`/`recvmsg_x` blast to local mock Solana TPU validator(s)
///    with full 4 KB wire validation and Ed25519 signature verification on the receiver.
pub async fn run_local_benchmark(cfg: BenchConfig) -> Result<QuicBenchReport> {
    if cfg.count == 0 {
        bail!("--count must be >= 1");
    }
    if cfg.tx_size == 0 || cfg.tx_size > MAX_TX_V1_SIZE {
        bail!("--tx-size must be in 1..={MAX_TX_V1_SIZE}");
    }
    let validators_n = cfg.validators.max(1);
    let fanout = cfg.fanout.clamp(1, validators_n);
    let endpoints = cfg.endpoints.max(1);
    let concurrency = cfg.concurrency.max(1);

    // Phase 1: Parallel 4 KB txv1 generation & signing.
    let payer = SigningKey::generate(&mut OsRng);
    let gen_start = Instant::now();
    let built_txs = generate_v1_batch_parallel(
        &payer,
        [0x33; 32],
        [0x77; 32],
        &[],
        TxV1Config::default(),
        cfg.count,
        cfg.tx_size,
        1,
    )?;
    let gen_elapsed = gen_start.elapsed();
    let raw_txs: Vec<Bytes> = built_txs.into_iter().map(|t| t.raw).collect();

    // Phase 2: Direct sendmsg_x vs single sendmsg comparison.
    let raw_syscall = run_raw_syscall_comparison(cfg.raw_syscall_datagrams, 1200).await?;

    // Phase 3: Spin up mock Solana TPU QUIC validator(s) and multi-endpoint JetQuicPool.
    let mut validators = Vec::with_capacity(validators_n);
    for _ in 0..validators_n {
        validators.push(MockTpuValidator::start(cfg.verify_sigs)?);
    }
    let validator_addrs: Vec<SocketAddr> = validators.iter().map(|v| v.addr()).collect();

    let pool = JetQuicPool::new(QuicPoolConfig::local_bench(endpoints))?;
    let prewarm = pool.prewarm_peers(&validator_addrs, endpoints).await;
    for res in &prewarm {
        if res.connected_endpoints == 0 {
            bail!(
                "failed to prewarm local mock validator {}: {:?}",
                res.peer,
                res.last_error
            );
        }
    }

    // Reset UDP counters after handshake so measurements reflect pure 4 KB txv1 data-plane traffic.
    pool.reset_udp_stats();
    for v in &validators {
        v.reset_udp_stats();
    }

    let expected_deliveries = (cfg.count * fanout) as u64;
    let sem = Arc::new(Semaphore::new(concurrency));
    let mut handles = Vec::with_capacity(cfg.count * fanout);
    let mut per_validator_expected = vec![0u64; validators_n];

    let bench_start = Instant::now();
    for (idx, tx) in raw_txs.into_iter().enumerate() {
        for f in 0..fanout {
            let v_idx = (idx + f) % validators_n;
            per_validator_expected[v_idx] += 1;
            let peer = validator_addrs[v_idx];
            let permit = sem.clone().acquire_owned().await?;
            let p = pool.clone();
            let payload = tx.clone();
            handles.push(tokio::spawn(async move {
                let t0 = Instant::now();
                let res = p.send_tx_to_peer(peer, payload).await;
                let us = t0.elapsed().as_secs_f64() * 1_000_000.0;
                drop(permit);
                (res, us)
            }));
        }
    }

    let mut latencies_us = Vec::with_capacity(handles.len());
    let mut send_errors = 0u64;
    for h in handles {
        let (res, us) = h.await?;
        if res.is_ok() {
            latencies_us.push(us);
        } else {
            send_errors += 1;
        }
    }
    let send_elapsed = bench_start.elapsed();

    if send_errors > 0 {
        bail!("{send_errors} QUIC stream sends failed during local benchmark");
    }

    // Wait for every mock validator to finish receiving and verifying all assigned 4 KB txs.
    let wait_timeout = Duration::from_secs(30);
    for (v, &expected) in validators.iter().zip(per_validator_expected.iter()) {
        if expected > 0 {
            let _ = v.wait_until_valid_txs(expected, wait_timeout).await;
        }
    }
    let e2e_elapsed = bench_start.elapsed();

    let mut valid_deliveries = 0u64;
    let mut invalid_deliveries = 0u64;
    let mut total_bytes_received = 0u64;
    let mut receiver_udp = UdpStatsSnapshot::default();
    for v in &validators {
        let s = v.stats();
        valid_deliveries += s.valid_txs;
        invalid_deliveries += s.invalid_txs;
        total_bytes_received += s.bytes_received;
        receiver_udp.merge(&v.udp_stats());
    }
    let sender_udp = pool.udp_stats_snapshot();
    let socket_tuning = pool.socket_tuning();

    pool.close_all();
    for v in &validators {
        v.shutdown();
    }

    latencies_us.sort_by(|a, b| a.total_cmp(b));
    let latency_p50_us = percentile(&latencies_us, 0.50);
    let latency_p95_us = percentile(&latencies_us, 0.95);
    let latency_p99_us = percentile(&latencies_us, 0.99);

    let secs = e2e_elapsed.as_secs_f64().max(1e-9);
    let unique_tps = (valid_deliveries as f64 / fanout as f64) / secs;
    let stream_tps = valid_deliveries as f64 / secs;
    let payload_mbps = (valid_deliveries as f64 * cfg.tx_size as f64 * 8.0) / (secs * 1_000_000.0);
    let udp_wire_mbps = (sender_udp.bytes_sent as f64 * 8.0) / (secs * 1_000_000.0);

    Ok(QuicBenchReport {
        count: cfg.count,
        tx_size: cfg.tx_size,
        endpoints,
        validators: validators_n,
        fanout,
        concurrency,
        verify_sigs: cfg.verify_sigs,
        gen_elapsed,
        send_elapsed,
        e2e_elapsed,
        expected_deliveries,
        valid_deliveries,
        invalid_deliveries,
        total_bytes_received,
        unique_tps,
        stream_tps,
        payload_mbps,
        udp_wire_mbps,
        latency_p50_us,
        latency_p95_us,
        latency_p99_us,
        sender_udp,
        receiver_udp,
        socket_tuning,
        raw_syscall,
    })
}

fn percentile(sorted: &[f64], q: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * q).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

pub fn print_bench_report(r: &QuicBenchReport) {
    println!("=== sol-quic-jet Local macOS 4 KB txv1 Benchmark ===");
    if let Some(t) = r.socket_tuning {
        println!(
            "Socket tuning      : SO_SNDBUF={} B, SO_RCVBUF={} B, IP_DONTFRAG={}, SO_NOSIGPIPE={}",
            t.sndbuf, t.rcvbuf, !t.may_fragment, t.nosigpipe
        );
    }
    println!(
        "Config             : txs={}, tx_size={} B, endpoints={}, validators={}, fanout={}, concurrency={}, verify_sigs={}",
        r.count, r.tx_size, r.endpoints, r.validators, r.fanout, r.concurrency, r.verify_sigs
    );
    println!(
        "txv1 build + sign  : {} txs in {:.2} ms ({:.0} tx/s on parallel rayon workers)",
        r.count,
        r.gen_elapsed.as_secs_f64() * 1000.0,
        r.count as f64 / r.gen_elapsed.as_secs_f64().max(1e-9)
    );
    println!();
    println!("--- Direct macOS Syscall Benchmark (sendmsg_x batch-64 vs single sendmsg) ---");
    println!(
        "Datagrams          : {} x {} B",
        r.raw_syscall.datagrams_target, r.raw_syscall.datagram_size
    );
    println!(
        "POSIX sendmsg      : {} sent in {:.2} ms ({} syscalls, {:.0} dgrams/s, 1.00 dgrams/syscall)",
        r.raw_syscall.single_sent,
        r.raw_syscall.single_elapsed.as_secs_f64() * 1000.0,
        r.raw_syscall.single_syscalls,
        r.raw_syscall.single_sent as f64 / r.raw_syscall.single_elapsed.as_secs_f64().max(1e-9)
    );
    println!(
        "Darwin sendmsg_x   : {} sent in {:.2} ms ({} syscalls, {:.0} dgrams/s, {:.2} dgrams/syscall)",
        r.raw_syscall.batch_sent,
        r.raw_syscall.batch_elapsed.as_secs_f64() * 1000.0,
        r.raw_syscall.batch_syscalls,
        r.raw_syscall.batch_sent as f64 / r.raw_syscall.batch_elapsed.as_secs_f64().max(1e-9),
        r.raw_syscall.batch_datagrams_per_syscall
    );
    println!(
        "Syscall savings    : {:.2}x fewer syscalls, {:.2}x wall-clock speedup",
        r.raw_syscall.syscall_reduction, r.raw_syscall.speedup
    );
    println!();
    println!("--- End-to-End 4 KB txv1 over QUIC + TLS 1.3 + sendmsg_x/recvmsg_x ---");
    println!(
        "Verified delivery  : {}/{} valid 4 KB txv1 (invalid={}, bytes_received={}/{})",
        r.valid_deliveries,
        r.expected_deliveries,
        r.invalid_deliveries,
        r.total_bytes_received,
        r.expected_deliveries * r.tx_size as u64
    );
    println!(
        "Wall time          : dispatch={:.2} ms, full_e2e_verified={:.2} ms",
        r.send_elapsed.as_secs_f64() * 1000.0,
        r.e2e_elapsed.as_secs_f64() * 1000.0
    );
    println!(
        "Throughput         : {:.1} TPS (unique 4 KB txs/s), {:.1} streams/s",
        r.unique_tps, r.stream_tps
    );
    println!(
        "Bandwidth          : {:.1} Mbps payload goodput, {:.1} Mbps UDP wire",
        r.payload_mbps, r.udp_wire_mbps
    );
    println!(
        "Stream latency     : p50={:.1} us, p95={:.1} us, p99={:.1} us",
        r.latency_p50_us, r.latency_p95_us, r.latency_p99_us
    );
    println!(
        "Sender sendmsg_x   : {} datagrams in {} syscalls ({:.2} datagrams/syscall, {:.0} syscalls/s, max_batch={}, multi_batches={})",
        r.sender_udp.datagrams_sent,
        r.sender_udp.sendmsg_x_calls,
        r.sender_udp.datagrams_per_syscall(),
        r.sender_udp.sendmsg_x_calls as f64 / r.e2e_elapsed.as_secs_f64().max(1e-9),
        r.sender_udp.max_send_batch,
        r.sender_udp.multi_datagram_sends
    );
    println!(
        "Receiver recvmsg_x : {} datagrams in {} syscalls ({:.2} datagrams/syscall)",
        r.receiver_udp.datagrams_received,
        r.receiver_udp.recvmsg_x_calls,
        r.receiver_udp.recv_datagrams_per_syscall()
    );
}
