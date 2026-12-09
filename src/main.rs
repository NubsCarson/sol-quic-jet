use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use arc_swap::ArcSwap;
use bytes::Bytes;
use clap::{Parser, Subcommand};
use tokio::sync::{Semaphore, watch};

use sol_quic_jet::bench::{BenchConfig, print_bench_report, run_local_benchmark};
use sol_quic_jet::filter::{DEFAULT_DEDUP_MAX_ENTRIES, DEFAULT_DEDUP_TTL};
use sol_quic_jet::identity::load_solana_keypair;
use sol_quic_jet::quic::{JetQuicPool, QuicPoolConfig};
use sol_quic_jet::relay::{
    DEFAULT_STAGE_MAX_BYTES, DEFAULT_STAGE_MAX_FILES, RelayConfig, RelayModeConfig, RelayServer,
    StageConfig, validate_loopback_surfpool_url,
};
use sol_quic_jet::rpc_control::{
    ControlPlaneConfig, MAINNET_RPC_URL, RpcControlClient, spawn_background_control_plane,
};
use sol_quic_jet::txv1::{
    MAX_TX_V1_SIZE, TxV1Config, decode_bs58_32, generate_v1_batch_parallel, load_raw_txs_from_path,
};

#[derive(Debug, Parser)]
#[command(
    name = "sol-quic-jet",
    version,
    about = "macOS syscall-minimized 4 KB txv1 Solana TPU QUIC sender"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run local 4 KB txv1 QUIC + TLS 1.3 + sendmsg_x/recvmsg_x benchmark (ZERO mainnet traffic).
    Bench {
        /// Number of unique 4 KB txv1 transactions to send and verify.
        #[arg(long, default_value_t = 5000)]
        count: usize,
        /// Exact wire size of each generated txv1 transaction (up to 4096 bytes).
        #[arg(long, default_value_t = MAX_TX_V1_SIZE)]
        tx_size: usize,
        /// Number of independent QUIC endpoints / random Ed25519 identities / UDP sockets.
        #[arg(long, default_value_t = 5)]
        endpoints: usize,
        /// Number of local mock Solana TPU QUIC validators to spin up.
        #[arg(long, default_value_t = 2)]
        validators: usize,
        /// Parallel fanout targets per transaction (1..=validators).
        #[arg(long, default_value_t = 1)]
        fanout: usize,
        /// Maximum concurrent in-flight QUIC uni streams.
        #[arg(long, default_value_t = 256)]
        concurrency: usize,
        /// Skip Ed25519 signature verification on mock validator (default verifies every tx).
        #[arg(long, default_value_t = false)]
        skip_verify: bool,
        /// Number of 1200B UDP datagrams in the direct sendmsg_x vs sendmsg syscall comparison.
        #[arg(long, default_value_t = 16_384)]
        raw_syscall_datagrams: usize,
    },

    /// Read-only mainnet topology check and QUIC TLS 1.3 handshake pre-warm probe (ZERO txs sent).
    ProbeMainnet {
        /// Solana RPC URL (control plane only; defaults to official mainnet-beta).
        #[arg(long, default_value = MAINNET_RPC_URL)]
        rpc_url: String,
        /// Upcoming leader slots to query via getSlotLeaders.
        #[arg(long, default_value_t = 32)]
        lookahead_slots: u64,
        /// Number of unique upcoming mainnet leaders to pre-warm QUIC TLS handshakes against.
        #[arg(long, default_value_t = 6)]
        leaders: usize,
        /// Number of local QUIC endpoints/identities to open for probing.
        #[arg(long, default_value_t = 2)]
        endpoints: usize,
        /// Prefer tpuForwardsQuic over tpuQuic when both are advertised.
        #[arg(long, default_value_t = false)]
        prefer_forwards: bool,
    },

    /// Direct-to-leader parallel 4 KB QUIC sender (STRICTLY GATED behind --confirm-mainnet-send).
    SendMainnet {
        /// Explicit safety gate required before sending ANY mainnet transaction.
        #[arg(long, default_value_t = false)]
        confirm_mainnet_send: bool,
        /// Solana RPC URL (background control plane only, NEVER on the send hotpath).
        #[arg(long, default_value = MAINNET_RPC_URL)]
        rpc_url: String,
        /// Number of independent QUIC endpoints / random Ed25519 identities / UDP sockets.
        #[arg(long, default_value_t = 5)]
        endpoints: usize,
        /// Number of upcoming leaders to fan out each transaction to in parallel.
        #[arg(long, default_value_t = 4)]
        fanout: usize,
        /// Upcoming leader slots to pre-warm ahead of schedule.
        #[arg(long, default_value_t = 32)]
        lookahead_slots: u64,
        /// Prefer tpuForwardsQuic over tpuQuic.
        #[arg(long, default_value_t = false)]
        prefer_forwards: bool,
        /// Path to pre-signed raw wire transaction file, directory, or length-prefixed bundle.
        #[arg(long)]
        raw_tx_path: Option<PathBuf>,
        /// Path to Solana payer keypair JSON file (when building txv1 txs directly).
        #[arg(long)]
        keypair: Option<PathBuf>,
        /// Target program ID (base58) when building txv1 transactions directly.
        #[arg(long)]
        program_id: Option<String>,
        /// Number of txv1 transactions to build and send when using --keypair.
        #[arg(long, default_value_t = 1)]
        count: usize,
        /// Exact byte size of built txv1 transactions (up to 4096 bytes).
        #[arg(long, default_value_t = MAX_TX_V1_SIZE)]
        tx_size: usize,
        /// Optional priority fee in micro-lamports per CU (sets SIMD-0385 config mask bits 0+1).
        #[arg(long)]
        priority_fee: Option<u64>,
        /// Optional compute unit limit (sets SIMD-0385 config mask bit 2).
        #[arg(long, default_value_t = 200_000)]
        compute_unit_limit: u32,
        /// Maximum concurrent QUIC uni streams.
        #[arg(long, default_value_t = 64)]
        concurrency: usize,
    },

    /// Run stateless IQLabs-only HTTP-to-QUIC TPU relay for browser-signed 4 KB txv1 bursts.
    Relay {
        /// Local HTTP listen address (e.g. 127.0.0.1:4899).
        #[arg(long, default_value = "127.0.0.1:4899")]
        bind: SocketAddr,
        /// Spin up N local mock Solana TPU QUIC leaders on 127.0.0.1 for 0-SOL E2E testing.
        #[arg(long)]
        local_mock: Option<usize>,
        /// Solana RPC URL (background control plane only when --local-mock is not set).
        #[arg(long, default_value = MAINNET_RPC_URL)]
        rpc_url: String,
        /// Explicit safety gate required to dispatch real mainnet QUIC transactions (otherwise dry-run warmup only).
        #[arg(long, default_value_t = false)]
        confirm_mainnet_send: bool,
        /// Number of independent QUIC endpoints / random Ed25519 identities / UDP sockets.
        #[arg(long, default_value_t = 8)]
        endpoints: usize,
        /// Number of leaders to fan out each transaction to in parallel.
        #[arg(long, default_value_t = 4)]
        fanout: usize,
        /// Maximum concurrent in-flight QUIC uni streams across the pool.
        #[arg(long, default_value_t = 256)]
        concurrency: usize,
        /// Maximum transactions accepted in a single POST /tpu/blast request.
        #[arg(long, default_value_t = 512)]
        max_batch: usize,
        /// Maximum HTTP request body size in bytes (enforced with HTTP 413).
        #[arg(long, default_value_t = 4_194_304)]
        max_body_bytes: usize,
        /// Maximum concurrent in-flight HTTP POST /tpu/blast requests (HTTP 429 if saturated).
        #[arg(long, default_value_t = 16)]
        max_inflight_requests: usize,
        /// Upcoming leader slots to pre-warm ahead of schedule in mainnet mode.
        #[arg(long, default_value_t = 32)]
        lookahead_slots: u64,
        /// Prefer tpuForwardsQuic over tpuQuic in mainnet mode.
        #[arg(long, default_value_t = false)]
        prefer_forwards: bool,
        /// Optional local directory for bounded atomic staging of validated post_chunk raw txs.
        #[arg(long)]
        stage_dir: Option<PathBuf>,
        /// Maximum staged .tx files retained under --stage-dir.
        #[arg(long, default_value_t = DEFAULT_STAGE_MAX_FILES)]
        stage_max_files: usize,
        /// Maximum total bytes retained under --stage-dir.
        #[arg(long, default_value_t = DEFAULT_STAGE_MAX_BYTES)]
        stage_max_bytes: u64,
        /// Short recent-signature dedup TTL in milliseconds (0 disables dedup).
        #[arg(long, default_value_t = DEFAULT_DEDUP_TTL.as_millis() as u64)]
        dedup_ttl_ms: u64,
        /// Maximum entries tracked in the bounded recent-signature dedup cache.
        #[arg(long, default_value_t = DEFAULT_DEDUP_MAX_ENTRIES)]
        dedup_max_entries: usize,
        /// Dev-test loopback-only Surfpool JSON-RPC transport (strictly refuses non-loopback URLs).
        #[arg(long)]
        surfpool_rpc: Option<String>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();

    let cli = Cli::parse();
    match cli.command {
        Command::Bench {
            count,
            tx_size,
            endpoints,
            validators,
            fanout,
            concurrency,
            skip_verify,
            raw_syscall_datagrams,
        } => {
            let report = run_local_benchmark(BenchConfig {
                count,
                tx_size,
                endpoints,
                validators,
                fanout,
                concurrency,
                verify_sigs: !skip_verify,
                raw_syscall_datagrams,
            })
            .await?;
            print_bench_report(&report);
            let expected_bytes = report.expected_deliveries * report.tx_size as u64;
            if report.valid_deliveries != report.expected_deliveries
                || report.invalid_deliveries != 0
                || report.total_bytes_received != expected_bytes
            {
                bail!(
                    "benchmark verification mismatch: valid={}/{}, invalid={}, bytes={}/{}",
                    report.valid_deliveries,
                    report.expected_deliveries,
                    report.invalid_deliveries,
                    report.total_bytes_received,
                    expected_bytes
                );
            }
            Ok(())
        }

        Command::ProbeMainnet {
            rpc_url,
            lookahead_slots,
            leaders,
            endpoints,
            prefer_forwards,
        } => {
            run_probe_mainnet(rpc_url, lookahead_slots, leaders, endpoints, prefer_forwards).await
        }

        Command::SendMainnet {
            confirm_mainnet_send,
            rpc_url,
            endpoints,
            fanout,
            lookahead_slots,
            prefer_forwards,
            raw_tx_path,
            keypair,
            program_id,
            count,
            tx_size,
            priority_fee,
            compute_unit_limit,
            concurrency,
        } => {
            // Strict safety gate: refuse immediately before any network activity or signing.
            if !confirm_mainnet_send {
                bail!(
                    "REFUSED: send-mainnet requires explicit --confirm-mainnet-send flag. \
                     Use `bench` for local benchmarks or `probe-mainnet` for read-only mainnet checks."
                );
            }

            run_send_mainnet(
                rpc_url,
                endpoints,
                fanout,
                lookahead_slots,
                prefer_forwards,
                raw_tx_path,
                keypair,
                program_id,
                count,
                tx_size,
                priority_fee,
                compute_unit_limit,
                concurrency,
            )
            .await
        }

        Command::Relay {
            bind,
            local_mock,
            rpc_url,
            confirm_mainnet_send,
            endpoints,
            fanout,
            concurrency,
            max_batch,
            max_body_bytes,
            max_inflight_requests,
            lookahead_slots,
            prefer_forwards,
            stage_dir,
            stage_max_files,
            stage_max_bytes,
            dedup_ttl_ms,
            dedup_max_entries,
            surfpool_rpc,
        } => {
            if local_mock.is_some() && confirm_mainnet_send {
                bail!("--local-mock and --confirm-mainnet-send are mutually exclusive");
            }
            if surfpool_rpc.is_some() && local_mock.is_some() {
                bail!("--surfpool-rpc and --local-mock are mutually exclusive");
            }
            if surfpool_rpc.is_some() && confirm_mainnet_send {
                bail!("--surfpool-rpc and --confirm-mainnet-send are mutually exclusive");
            }
            let mode = if let Some(sp_url) = surfpool_rpc {
                let validated = validate_loopback_surfpool_url(&sp_url)?;
                RelayModeConfig::SurfpoolRpc { rpc_url: validated }
            } else if let Some(validators) = local_mock {
                RelayModeConfig::LocalMock { validators }
            } else {
                RelayModeConfig::Mainnet {
                    rpc_url,
                    confirm_mainnet_send,
                    lookahead_slots,
                    prefer_forwards,
                }
            };
            let stage = stage_dir.map(|dir| StageConfig {
                dir,
                max_files: stage_max_files,
                max_bytes: stage_max_bytes,
            });
            run_relay(RelayConfig {
                bind,
                mode,
                endpoints,
                fanout,
                concurrency,
                max_batch,
                max_body_bytes,
                max_inflight_requests,
                capture_mock_payloads: false,
                stage,
                dedup_ttl: Duration::from_millis(dedup_ttl_ms),
                dedup_max_entries,
            })
            .await
        }
    }
}

async fn run_probe_mainnet(
    rpc_url: String,
    lookahead_slots: u64,
    leaders_limit: usize,
    endpoints: usize,
    prefer_forwards: bool,
) -> Result<()> {
    println!("=== sol-quic-jet Read-Only Mainnet Probe (ZERO transactions sent) ===");
    println!("RPC control plane  : {rpc_url}");

    let rpc = RpcControlClient::new(rpc_url)?;
    let t0 = Instant::now();
    let cluster_nodes = rpc.fetch_cluster_nodes().await?;
    let snapshot = rpc
        .refresh_snapshot(&cluster_nodes, lookahead_slots)
        .await?;
    let rpc_ms = t0.elapsed().as_secs_f64() * 1000.0;

    println!(
        "Cluster topology   : {} nodes ({} with tpuQuic), fetched in {:.1} ms",
        snapshot.total_cluster_nodes, snapshot.nodes_with_tpu_quic, rpc_ms
    );
    println!(
        "Chain state        : slot={}, blockhash={}, last_valid_block_height={}",
        snapshot.current_slot, snapshot.recent_blockhash_bs58, snapshot.last_valid_block_height
    );
    println!();
    println!("Upcoming leader schedule ({} windows):", snapshot.upcoming_leaders.len());
    for l in snapshot.upcoming_leaders.iter().take(leaders_limit.max(8)) {
        println!(
            "  slots {}..{} ({} slots) | leader={} | tpuQuic={} | tpuForwardsQuic={}",
            l.start_slot,
            l.start_slot + l.slot_count - 1,
            l.slot_count,
            l.pubkey,
            l.tpu_quic
                .map(|a| a.to_string())
                .unwrap_or_else(|| "none".to_string()),
            l.tpu_forwards_quic
                .map(|a| a.to_string())
                .unwrap_or_else(|| "none".to_string()),
        );
    }

    let targets = snapshot.target_addrs(leaders_limit.max(1), prefer_forwards);
    if targets.is_empty() {
        bail!("no upcoming mainnet leaders resolved with a QUIC TPU address");
    }

    let pool_cfg = QuicPoolConfig {
        num_endpoints: endpoints.max(1),
        handshake_timeout: Duration::from_secs(4),
        ..QuicPoolConfig::default()
    };
    let pool = JetQuicPool::new(pool_cfg)?;
    if let Some(t) = pool.socket_tuning() {
        println!();
        println!(
            "Local macOS socket : SO_SNDBUF={} B, SO_RCVBUF={} B, IP_DONTFRAG={}, endpoints={}",
            t.sndbuf,
            t.rcvbuf,
            !t.may_fragment,
            pool.num_endpoints()
        );
    }
    println!(
        "Random identities  : {:?}",
        pool.identity_pubkeys()
    );
    println!(
        "Pre-warming QUIC TLS 1.3 (ALPN solana-tpu) to {} unique mainnet leaders...",
        targets.len()
    );

    let results = pool.prewarm_peers(&targets, pool.num_endpoints()).await;
    let mut leaders_connected = 0usize;
    let mut total_conns = 0usize;
    for r in &results {
        if r.connected_endpoints > 0 {
            leaders_connected += 1;
            total_conns += r.connected_endpoints;
        }
        println!(
            "  peer {:21} | connected={}/{} | min_handshake_ms={} | status={}",
            r.peer.to_string(),
            r.connected_endpoints,
            r.total_endpoints,
            r.min_rtt_ms
                .map(|ms| format!("{ms:.1}"))
                .unwrap_or_else(|| "n/a".to_string()),
            if r.connected_endpoints > 0 {
                "OK".to_string()
            } else {
                r.last_error.clone().unwrap_or_else(|| "failed".to_string())
            }
        );
    }

    let udp = pool.udp_stats_snapshot();
    pool.close_all();

    println!();
    println!(
        "Probe summary      : leaders_connected={}/{}, total_quic_conns={}, sendmsg_x_calls={}, recvmsg_x_calls={}, transactions_sent=0",
        leaders_connected,
        results.len(),
        total_conns,
        udp.sendmsg_x_calls,
        udp.recvmsg_x_calls
    );

    if leaders_connected == 0 {
        bail!("0 mainnet leader QUIC handshakes succeeded (check outbound UDP firewall)");
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_send_mainnet(
    rpc_url: String,
    endpoints: usize,
    fanout: usize,
    lookahead_slots: u64,
    prefer_forwards: bool,
    raw_tx_path: Option<PathBuf>,
    keypair: Option<PathBuf>,
    program_id: Option<String>,
    count: usize,
    tx_size: usize,
    priority_fee: Option<u64>,
    compute_unit_limit: u32,
    concurrency: usize,
) -> Result<()> {
    let rpc = Arc::new(RpcControlClient::new(rpc_url)?);
    let cluster_nodes = rpc.fetch_cluster_nodes().await?;
    let initial_snapshot = rpc
        .refresh_snapshot(&cluster_nodes, lookahead_slots)
        .await?;

    let (txs, sample_sigs): (Vec<Bytes>, Vec<String>) = if let Some(path) = raw_tx_path {
        let loaded = load_raw_txs_from_path(&path)
            .with_context(|| format!("load pre-signed transactions from {}", path.display()))?;
        (loaded, Vec::new())
    } else {
        let kp_path = keypair
            .context("provide either --raw-tx-path or --keypair + --program-id")?;
        let prog_str = program_id
            .context("--program-id is required when building txv1 transactions with --keypair")?;
        let signer = load_solana_keypair(&kp_path)?;
        let prog = decode_bs58_32(&prog_str)?;
        let cfg = TxV1Config {
            priority_fee_micro_lamports: priority_fee,
            compute_unit_limit: Some(compute_unit_limit),
            ..TxV1Config::default()
        };
        let nonce_start = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(1);
        let built = generate_v1_batch_parallel(
            &signer,
            initial_snapshot.recent_blockhash,
            prog,
            &[],
            cfg,
            count,
            tx_size,
            nonce_start,
        )?;
        let mut sigs = Vec::new();
        for b in built.iter().take(3) {
            sigs.push(b.signature_bs58());
        }
        if built.len() > 3
            && let Some(last) = built.last()
        {
            sigs.push(last.signature_bs58());
        }
        (built.into_iter().map(|b| b.raw).collect(), sigs)
    };

    if txs.is_empty() {
        bail!("no transactions to send");
    }

    let pool = JetQuicPool::new(QuicPoolConfig {
        num_endpoints: endpoints.max(1),
        ..QuicPoolConfig::default()
    })?;

    let initial_targets = initial_snapshot.target_addrs(fanout.max(1), prefer_forwards);
    if initial_targets.is_empty() {
        bail!("no upcoming mainnet leaders resolved with a QUIC TPU address");
    }

    let prewarm = pool
        .prewarm_peers(&initial_targets, pool.num_endpoints())
        .await;
    let connected_leaders = prewarm.iter().filter(|r| r.connected_endpoints > 0).count();
    if connected_leaders == 0 {
        bail!("failed to pre-warm any upcoming mainnet leader QUIC connections");
    }

    let topology = Arc::new(ArcSwap::from_pointee(initial_snapshot));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let bg_handle = spawn_background_control_plane(
        rpc,
        pool.clone(),
        topology.clone(),
        cluster_nodes,
        ControlPlaneConfig {
            lookahead_slots,
            prewarm_fanout: fanout.max(1) + 2,
            prefer_forwards,
            endpoints_per_peer: pool.num_endpoints(),
        },
        shutdown_rx,
    );

    // Wait-free, RPC-free, confirmation-free, lock-free send hotpath.
    pool.reset_udp_stats();
    let sem = Arc::new(Semaphore::new(concurrency.max(1)));
    let start = Instant::now();
    let mut handles = Vec::with_capacity(txs.len() * fanout.max(1));

    let total_txs = txs.len();
    for tx in txs {
        // Wait-free ArcSwap snapshot load (ZERO RPC, ZERO locks).
        let snap = topology.load();
        let targets = snap.target_addrs(fanout.max(1), prefer_forwards);
        for peer in targets {
            let permit = sem.clone().acquire_owned().await?;
            let p = pool.clone();
            let payload = tx.clone();
            handles.push(tokio::spawn(async move {
                let _ = p.send_tx_to_peer(peer, payload).await;
                drop(permit);
            }));
        }
    }

    for h in handles {
        let _ = h.await;
    }
    let elapsed = start.elapsed();

    // Allow queued QUIC STREAM packets to flush over WAN RTT before closing connections.
    tokio::time::sleep(Duration::from_millis(1500)).await;

    let _ = shutdown_tx.send(true);
    let _ = bg_handle.await;

    let (ok_streams, err_streams, misses) = pool.stream_counters();
    let udp = pool.udp_stats_snapshot();
    pool.close_all();

    let tps = total_txs as f64 / elapsed.as_secs_f64().max(1e-9);
    let stream_rate = ok_streams as f64 / elapsed.as_secs_f64().max(1e-9);
    println!(
        "Mainnet send done  : txs={}, elapsed={:.2} ms, tx_dispatch_tps={:.1}, stream_tps={:.1}, streams_ok={}, streams_err={}, conn_misses={}, datagrams_sent={}, sendmsg_x_calls={}, datagrams_per_syscall={:.2}",
        total_txs,
        elapsed.as_secs_f64() * 1000.0,
        tps,
        stream_rate,
        ok_streams,
        err_streams,
        misses,
        udp.datagrams_sent,
        udp.sendmsg_x_calls,
        udp.datagrams_per_syscall()
    );
    if !sample_sigs.is_empty() {
        println!("Sample signatures  : {}", sample_sigs.join(", "));
    }
    Ok(())
}

async fn run_relay(cfg: RelayConfig) -> Result<()> {
    let endpoints = cfg.endpoints;
    let fanout = cfg.fanout;
    let concurrency = cfg.concurrency;
    let max_batch = cfg.max_batch;
    let max_body_bytes = cfg.max_body_bytes;
    let stage_summary = cfg
        .stage
        .as_ref()
        .map(|s| format!("{} (max_files={}, max_bytes={})", s.dir.display(), s.max_files, s.max_bytes));
    let dedup_ms = cfg.dedup_ttl.as_millis();
    let server = RelayServer::start(cfg).await?;

    println!("=== sol-quic-jet Stateless IQLabs-Only QUIC TPU Relay ===");
    println!("Mode               : {}", server.mode());
    println!("HTTP bind          : http://{}", server.bound_addr());
    println!("Allowlist          : {}", server.allowlist().join(", "));
    println!(
        "QUIC pool          : leaders_warmed={}, endpoints={}, fanout={}, concurrency={}",
        server.leaders_warmed(),
        endpoints,
        fanout,
        concurrency
    );
    println!(
        "Limits             : max_batch={}, max_body_bytes={}, dedup_ttl_ms={}",
        max_batch, max_body_bytes, dedup_ms
    );
    if let Some(st) = stage_summary {
        println!("Stage dir          : {st}");
    }
    let mock_addrs = server.mock_leader_addrs();
    if !mock_addrs.is_empty() {
        let joined: Vec<String> = mock_addrs.iter().map(ToString::to_string).collect();
        println!("Mock QUIC leaders  : {}", joined.join(", "));
    }
    println!("Endpoints          : GET /health, POST /tpu/blast (octet-stream | json), OPTIONS *");

    wait_for_shutdown_signal().await;
    println!("Shutting down sol-quic-jet relay...");
    server.shutdown().await;
    Ok(())
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
