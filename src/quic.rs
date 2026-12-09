use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use bytes::Bytes;
use quinn::{
    ClientConfig, Connection, Endpoint, EndpointConfig, IdleTimeout, ServerConfig, TokioRuntime,
    TransportConfig, VarInt,
};
use thiserror::Error;
use tokio::sync::{Mutex, Notify};

use crate::filter::verify_legacy_tx_signatures;
use crate::identity::{QuicIdentity, sni_for_peer};
use crate::macos_udp::{MacOsBatchUdpSocket, SocketTuningInfo, UdpStatsSnapshot};
use crate::txv1::{MAX_TX_V1_SIZE, ParsedTxV1, V1_VERSION_BYTE};

#[derive(Debug, Error)]
pub enum QuicSendError {
    #[error("no warm QUIC connection available for peer {0}")]
    NoWarmConnection(SocketAddr),
    #[error("open_uni failed: {0}")]
    OpenUni(#[from] quinn::ConnectionError),
    #[error("write_chunk failed: {0}")]
    WriteChunk(#[from] quinn::WriteError),
    #[error("stream finish failed: {0}")]
    Finish(#[from] quinn::ClosedStream),
}

/// Transport and pooling configuration modeled after rpcpool/yellowstone-jet.
#[derive(Debug, Clone)]
pub struct QuicPoolConfig {
    pub num_endpoints: usize,
    pub bind_ip: IpAddr,
    pub initial_rtt: Duration,
    pub send_window: u64,
    pub max_idle_timeout: Duration,
    pub keep_alive_interval: Duration,
    pub handshake_timeout: Duration,
}

impl Default for QuicPoolConfig {
    fn default() -> Self {
        Self {
            num_endpoints: 5,
            bind_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            initial_rtt: Duration::from_millis(50),
            send_window: 16 * 1024 * 1024,
            max_idle_timeout: Duration::from_secs(10),
            keep_alive_interval: Duration::from_secs(1),
            handshake_timeout: Duration::from_secs(3),
        }
    }
}

impl QuicPoolConfig {
    /// Local loopback benchmark preset (low initial RTT, loopback bind).
    pub fn local_bench(num_endpoints: usize) -> Self {
        Self {
            num_endpoints: num_endpoints.max(1),
            bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            initial_rtt: Duration::from_millis(5),
            send_window: 32 * 1024 * 1024,
            max_idle_timeout: Duration::from_secs(10),
            keep_alive_interval: Duration::from_secs(1),
            handshake_timeout: Duration::from_secs(3),
        }
    }
}

/// Build the exact `yellowstone-jet` client `TransportConfig` tuned for 4 KB `txv1` bursts.
pub fn build_client_transport_config(cfg: &QuicPoolConfig) -> Result<Arc<TransportConfig>> {
    let mut transport = TransportConfig::default();
    transport.datagram_receive_buffer_size(None);
    transport.max_concurrent_bidi_streams(0u32.into());
    transport.max_concurrent_uni_streams(0u32.into());
    transport.max_idle_timeout(Some(
        IdleTimeout::try_from(cfg.max_idle_timeout).context("invalid max_idle_timeout")?,
    ));
    transport.keep_alive_interval(Some(cfg.keep_alive_interval));
    // Critical yellowstone-jet setting: finish each 4 KB tx stream completely before interleaving.
    transport.send_fairness(false);
    // Keep GSO segmentation offload enabled so quinn batches up to 10 segments per Transmit
    // into a single Darwin sendmsg_x syscall on our MacOsBatchUdpSocket.
    transport.enable_segmentation_offload(true);
    transport.initial_mtu(1200);
    transport.initial_rtt(cfg.initial_rtt);
    transport.send_window(cfg.send_window);
    Ok(Arc::new(transport))
}

struct JetEndpoint {
    endpoint: Endpoint,
    socket: Arc<MacOsBatchUdpSocket>,
    identity: QuicIdentity,
    /// Wait-free read snapshot of warm connections for the send hotpath.
    conns: ArcSwap<HashMap<SocketAddr, Connection>>,
    /// Control-plane-only serialization lock for publishing updated snapshots.
    /// NEVER touched on the send hotpath.
    control_lock: Mutex<()>,
}

/// Multi-identity, multi-socket QUIC endpoint pool with wait-free `ArcSwap` hotpath lookups
/// and macOS `sendmsg_x`/`recvmsg_x` UDP sockets.
pub struct JetQuicPool {
    endpoints: Vec<JetEndpoint>,
    rr_cursor: AtomicUsize,
    config: QuicPoolConfig,
    streams_sent: AtomicU64,
    streams_failed: AtomicU64,
    conn_misses: AtomicU64,
}

#[derive(Debug, Clone)]
pub struct PeerPrewarmResult {
    pub peer: SocketAddr,
    pub connected_endpoints: usize,
    pub total_endpoints: usize,
    pub min_rtt_ms: Option<f64>,
    pub last_error: Option<String>,
}

impl JetQuicPool {
    /// Create `config.num_endpoints` independent QUIC endpoints, each with its own fresh random
    /// Ed25519 Solana identity, X.509 cert, and dedicated macOS `sendmsg_x` UDP socket.
    pub fn new(config: QuicPoolConfig) -> Result<Arc<Self>> {
        let count = config.num_endpoints.max(1);
        let transport = build_client_transport_config(&config)?;
        let mut endpoints = Vec::with_capacity(count);

        for _ in 0..count {
            let identity = QuicIdentity::generate_random();
            let crypto = identity.build_client_crypto_config()?;
            let mut client_cfg = ClientConfig::new(Arc::new(crypto));
            client_cfg.transport_config(transport.clone());

            let bind_addr = SocketAddr::new(config.bind_ip, 0);
            let socket = MacOsBatchUdpSocket::bind(bind_addr)
                .with_context(|| format!("bind MacOsBatchUdpSocket on {bind_addr}"))?;

            let mut endpoint = Endpoint::new_with_abstract_socket(
                EndpointConfig::default(),
                None,
                socket.clone(),
                Arc::new(TokioRuntime),
            )
            .context("create quinn Endpoint with MacOsBatchUdpSocket")?;
            endpoint.set_default_client_config(client_cfg);

            endpoints.push(JetEndpoint {
                endpoint,
                socket,
                identity,
                conns: ArcSwap::from_pointee(HashMap::new()),
                control_lock: Mutex::new(()),
            });
        }

        Ok(Arc::new(Self {
            endpoints,
            rr_cursor: AtomicUsize::new(0),
            config,
            streams_sent: AtomicU64::new(0),
            streams_failed: AtomicU64::new(0),
            conn_misses: AtomicU64::new(0),
        }))
    }

    pub fn num_endpoints(&self) -> usize {
        self.endpoints.len()
    }

    pub fn identity_pubkeys(&self) -> Vec<String> {
        self.endpoints
            .iter()
            .map(|ep| ep.identity.pubkey_bs58())
            .collect()
    }

    pub fn socket_tuning(&self) -> Option<SocketTuningInfo> {
        self.endpoints.first().map(|ep| ep.socket.tuning())
    }

    /// Aggregate atomic UDP syscall stats across all endpoints in the pool.
    pub fn udp_stats_snapshot(&self) -> UdpStatsSnapshot {
        let mut total = UdpStatsSnapshot::default();
        for ep in &self.endpoints {
            total.merge(&ep.socket.stats().snapshot());
        }
        total
    }

    pub fn reset_udp_stats(&self) {
        for ep in &self.endpoints {
            ep.socket.stats().reset();
        }
    }

    pub fn stream_counters(&self) -> (u64, u64, u64) {
        (
            self.streams_sent.load(Ordering::Relaxed),
            self.streams_failed.load(Ordering::Relaxed),
            self.conn_misses.load(Ordering::Relaxed),
        )
    }

    /// Background control-plane helper: pre-warm QUIC TLS 1.3 connections to `peer`
    /// across up to `max_endpoints` endpoints in parallel.
    pub async fn prewarm_peer(&self, peer: SocketAddr, max_endpoints: usize) -> PeerPrewarmResult {
        let limit = max_endpoints.min(self.endpoints.len()).max(1);
        let sni = sni_for_peer(peer);
        let timeout_dur = self.config.handshake_timeout;

        let mut handles = Vec::with_capacity(limit);
        for idx in 0..limit {
            let ep = &self.endpoints[idx];
            // Check existing warm connection first (wait-free).
            let existing = ep.conns.load().get(&peer).cloned();
            if let Some(conn) = existing
                && conn.close_reason().is_none()
            {
                let rtt_ms = conn.rtt().as_secs_f64() * 1000.0;
                handles.push(tokio::spawn(async move {
                    Ok::<(usize, Option<Connection>, f64), String>((idx, None, rtt_ms))
                }));
                continue;
            }

            let endpoint = ep.endpoint.clone();
            let sni_clone = sni.clone();
            handles.push(tokio::spawn(async move {
                let start = Instant::now();
                let connecting = endpoint
                    .connect(peer, &sni_clone)
                    .map_err(|e| format!("connect init failed: {e}"))?;
                let conn = tokio::time::timeout(timeout_dur, connecting)
                    .await
                    .map_err(|_| format!("handshake timeout ({}ms)", timeout_dur.as_millis()))?
                    .map_err(|e| format!("handshake failed: {e}"))?;
                let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
                Ok((idx, Some(conn), elapsed_ms))
            }));
        }

        let mut connected = 0usize;
        let mut min_rtt_ms: Option<f64> = None;
        let mut last_error: Option<String> = None;

        for h in handles {
            match h.await {
                Ok(Ok((idx, maybe_new_conn, rtt_ms))) => {
                    connected += 1;
                    min_rtt_ms = Some(match min_rtt_ms {
                        Some(prev) => prev.min(rtt_ms),
                        None => rtt_ms,
                    });
                    if let Some(conn) = maybe_new_conn {
                        let ep = &self.endpoints[idx];
                        let _guard = ep.control_lock.lock().await;
                        let mut next = (**ep.conns.load()).clone();
                        next.insert(peer, conn);
                        ep.conns.store(Arc::new(next));
                    }
                }
                Ok(Err(err)) => {
                    last_error = Some(err);
                }
                Err(join_err) => {
                    last_error = Some(format!("task join error: {join_err}"));
                }
            }
        }

        PeerPrewarmResult {
            peer,
            connected_endpoints: connected,
            total_endpoints: limit,
            min_rtt_ms,
            last_error,
        }
    }

    /// Pre-warm a list of unique leader addresses concurrently in the background control plane.
    pub async fn prewarm_peers(
        self: &Arc<Self>,
        peers: &[SocketAddr],
        endpoints_per_peer: usize,
    ) -> Vec<PeerPrewarmResult> {
        let mut tasks = Vec::with_capacity(peers.len());
        for &peer in peers {
            let pool = self.clone();
            tasks.push(tokio::spawn(async move {
                pool.prewarm_peer(peer, endpoints_per_peer).await
            }));
        }
        let mut results = Vec::with_capacity(tasks.len());
        for t in tasks {
            if let Ok(res) = t.await {
                results.push(res);
            }
        }
        results
    }

    /// Evict closed/dropped connections (e.g., Agave unstaked swQoS eviction) in control plane.
    pub async fn prune_closed(&self) {
        for ep in &self.endpoints {
            let current = ep.conns.load();
            if current.values().any(|c| c.close_reason().is_some()) {
                let _guard = ep.control_lock.lock().await;
                let mut next = (**ep.conns.load()).clone();
                next.retain(|_, c| c.close_reason().is_none());
                ep.conns.store(Arc::new(next));
            }
        }
    }

    /// Wait-free hotpath lookup for a live pre-warmed QUIC connection to `peer`.
    /// ZERO mutexes, ZERO RwLocks, ZERO RPC calls, ZERO allocations.
    #[inline]
    pub fn get_warm_connection(&self, peer: SocketAddr) -> Option<Connection> {
        let len = self.endpoints.len();
        let start = self.rr_cursor.fetch_add(1, Ordering::Relaxed) % len;
        for offset in 0..len {
            let ep = &self.endpoints[(start + offset) % len];
            let guard = ep.conns.load();
            if let Some(conn) = guard.get(&peer)
                && conn.close_reason().is_none()
            {
                return Some(conn.clone());
            }
        }
        self.conn_misses.fetch_add(1, Ordering::Relaxed);
        None
    }

    /// Wait-free hotpath fire-and-forget send of one 4 KB `txv1` transaction on a single
    /// unidirectional QUIC stream (`open_uni` -> zero-copy `write_chunk(Bytes)` -> `finish()`).
    /// Performs ZERO RPC calls, ZERO confirmation polling, and ZERO locks.
    #[inline]
    pub async fn send_tx_to_peer(&self, peer: SocketAddr, tx: Bytes) -> Result<(), QuicSendError> {
        let conn = self
            .get_warm_connection(peer)
            .ok_or(QuicSendError::NoWarmConnection(peer))?;
        match send_tx_on_connection(&conn, tx).await {
            Ok(()) => {
                self.streams_sent.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            Err(e) => {
                self.streams_failed.fetch_add(1, Ordering::Relaxed);
                Err(e)
            }
        }
    }

    /// Fan out a single transaction in parallel across deduplicated target leader addresses
    /// (fire-and-forget uni streams). Returns number of targets where a warm connection was found
    /// and a send task was dispatched.
    pub fn send_tx_fanout_spawn(self: &Arc<Self>, peers: &[SocketAddr], tx: Bytes) -> usize {
        let mut dispatched = 0usize;
        let mut seen = [Option::<SocketAddr>::None; 16];
        let mut seen_len = 0usize;

        for &peer in peers {
            if seen[..seen_len].contains(&Some(peer)) {
                continue;
            }
            if seen_len < seen.len() {
                seen[seen_len] = Some(peer);
                seen_len += 1;
            }
            if let Some(conn) = self.get_warm_connection(peer) {
                let payload = tx.clone();
                let pool = self.clone();
                tokio::spawn(async move {
                    match send_tx_on_connection(&conn, payload).await {
                        Ok(()) => {
                            pool.streams_sent.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(_) => {
                            pool.streams_failed.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                });
                dispatched += 1;
            }
        }
        dispatched
    }

    /// Wait-free count of unique peers that currently have at least one live warm QUIC connection.
    pub fn count_warm_peers(&self, peers: &[SocketAddr]) -> usize {
        peers
            .iter()
            .filter(|peer| {
                self.endpoints.iter().any(|ep| {
                    ep.conns
                        .load()
                        .get(peer)
                        .is_some_and(|c| c.close_reason().is_none())
                })
            })
            .count()
    }

    /// Gracefully close all endpoints cleanly.
    pub fn close_all(&self) {
        for ep in &self.endpoints {
            ep.endpoint.close(0u32.into(), b"shutdown");
        }
    }
}

/// Core fire-and-forget QUIC unidirectional stream send:
/// `open_uni` -> zero-copy `write_chunk(Bytes)` -> `finish()`.
#[inline]
pub async fn send_tx_on_connection(conn: &Connection, tx: Bytes) -> Result<(), QuicSendError> {
    let mut stream = conn.open_uni().await?;
    stream.write_chunk(tx).await?;
    stream.finish()?;
    Ok(())
}

/// Local mock Solana TPU QUIC validator used by `bench` and integration tests.
/// Uses our own `MacOsBatchUdpSocket` (`sendmsg_x` / `recvmsg_x`), accepts ALPN `solana-tpu`,
/// receives 4,096-byte `txv1` payloads on uni streams, and validates structure + Ed25519 signatures.
pub struct MockTpuValidator {
    addr: SocketAddr,
    endpoint: Endpoint,
    socket: Arc<MacOsBatchUdpSocket>,
    stats: Arc<MockValidatorStats>,
    done_notify: Arc<Notify>,
    target_txs: Arc<AtomicU64>,
    streams_notify: Arc<Notify>,
    target_streams: Arc<AtomicU64>,
    captured: Option<Arc<std::sync::Mutex<Vec<Bytes>>>>,
}

#[derive(Debug, Default)]
pub struct MockValidatorStats {
    pub connections_accepted: AtomicU64,
    pub streams_received: AtomicU64,
    pub valid_txs: AtomicU64,
    pub invalid_txs: AtomicU64,
    pub bytes_received: AtomicU64,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct MockValidatorSnapshot {
    pub connections_accepted: u64,
    pub streams_received: u64,
    pub valid_txs: u64,
    pub invalid_txs: u64,
    pub bytes_received: u64,
}

impl MockValidatorStats {
    pub fn snapshot(&self) -> MockValidatorSnapshot {
        MockValidatorSnapshot {
            connections_accepted: self.connections_accepted.load(Ordering::Relaxed),
            streams_received: self.streams_received.load(Ordering::Relaxed),
            valid_txs: self.valid_txs.load(Ordering::Relaxed),
            invalid_txs: self.invalid_txs.load(Ordering::Relaxed),
            bytes_received: self.bytes_received.load(Ordering::Relaxed),
        }
    }
}

impl MockTpuValidator {
    pub fn start(verify_signatures: bool) -> Result<Self> {
        Self::start_with_capture(verify_signatures, false)
    }

    /// Start a local mock Solana TPU QUIC validator with optional raw tx byte capture for tests.
    pub fn start_with_capture(verify_signatures: bool, capture_payloads: bool) -> Result<Self> {
        let identity = QuicIdentity::generate_random();
        let crypto = identity.build_mock_server_crypto_config()?;

        let mut transport = TransportConfig::default();
        transport.max_concurrent_bidi_streams(0u32.into());
        transport.max_concurrent_uni_streams(VarInt::from_u32(4096));
        transport.receive_window(VarInt::from_u32(64 * 1024 * 1024));
        transport.stream_receive_window(VarInt::from_u32(1024 * 1024));
        transport.max_idle_timeout(Some(IdleTimeout::try_from(Duration::from_secs(30))?));
        transport.initial_mtu(1200);
        transport.initial_rtt(Duration::from_millis(5));
        transport.enable_segmentation_offload(true);

        let mut server_cfg = ServerConfig::with_crypto(Arc::new(crypto));
        server_cfg.transport_config(Arc::new(transport));

        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let socket = MacOsBatchUdpSocket::bind(bind_addr)?;
        let addr = socket.bound_addr();

        let endpoint = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            Some(server_cfg),
            socket.clone(),
            Arc::new(TokioRuntime),
        )?;

        let stats = Arc::new(MockValidatorStats::default());
        let done_notify = Arc::new(Notify::new());
        let target_txs = Arc::new(AtomicU64::new(u64::MAX));
        let streams_notify = Arc::new(Notify::new());
        let target_streams = Arc::new(AtomicU64::new(u64::MAX));
        let captured = capture_payloads.then(|| Arc::new(std::sync::Mutex::new(Vec::new())));

        let ep_accept = endpoint.clone();
        let stats_accept = stats.clone();
        let notify_accept = done_notify.clone();
        let target_accept = target_txs.clone();
        let streams_notify_accept = streams_notify.clone();
        let target_streams_accept = target_streams.clone();
        let captured_accept = captured.clone();

        tokio::spawn(async move {
            while let Some(incoming) = ep_accept.accept().await {
                let stats_conn = stats_accept.clone();
                let notify_conn = notify_accept.clone();
                let target_conn = target_accept.clone();
                let streams_notify_conn = streams_notify_accept.clone();
                let target_streams_conn = target_streams_accept.clone();
                let captured_conn = captured_accept.clone();
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else {
                        return;
                    };
                    stats_conn
                        .connections_accepted
                        .fetch_add(1, Ordering::Relaxed);
                    loop {
                        let Ok(mut recv) = conn.accept_uni().await else {
                            break;
                        };
                        let stats_s = stats_conn.clone();
                        let notify_s = notify_conn.clone();
                        let target_s = target_conn.clone();
                        let streams_notify_s = streams_notify_conn.clone();
                        let target_streams_s = target_streams_conn.clone();
                        let captured_s = captured_conn.clone();
                        tokio::spawn(async move {
                            match recv.read_to_end(MAX_TX_V1_SIZE + 1).await {
                                Ok(buf) => {
                                    stats_s
                                        .bytes_received
                                        .fetch_add(buf.len() as u64, Ordering::Relaxed);

                                    let ok = if verify_signatures {
                                        if buf.first() == Some(&V1_VERSION_BYTE) {
                                            ParsedTxV1::parse_and_verify(&buf).is_ok()
                                        } else {
                                            verify_legacy_tx_signatures(&buf).is_ok()
                                        }
                                    } else {
                                        !buf.is_empty() && buf.len() <= MAX_TX_V1_SIZE
                                    };

                                    if ok {
                                        if let Some(ref cap) = captured_s
                                            && let Ok(mut guard) = cap.lock()
                                        {
                                            guard.push(Bytes::from(buf));
                                        }
                                        let prev =
                                            stats_s.valid_txs.fetch_add(1, Ordering::Relaxed);
                                        if prev + 1 >= target_s.load(Ordering::Relaxed) {
                                            notify_s.notify_waiters();
                                        }
                                    } else {
                                        stats_s.invalid_txs.fetch_add(1, Ordering::Relaxed);
                                    }
                                    let prev_s =
                                        stats_s.streams_received.fetch_add(1, Ordering::Relaxed);
                                    if prev_s + 1 >= target_streams_s.load(Ordering::Relaxed) {
                                        streams_notify_s.notify_waiters();
                                    }
                                }
                                Err(_) => {
                                    stats_s.invalid_txs.fetch_add(1, Ordering::Relaxed);
                                    let prev_s =
                                        stats_s.streams_received.fetch_add(1, Ordering::Relaxed);
                                    if prev_s + 1 >= target_streams_s.load(Ordering::Relaxed) {
                                        streams_notify_s.notify_waiters();
                                    }
                                }
                            }
                        });
                    }
                });
            }
        });

        Ok(Self {
            addr,
            endpoint,
            socket,
            stats,
            done_notify,
            target_txs,
            streams_notify,
            target_streams,
            captured,
        })
    }

    pub fn captured_payloads(&self) -> Vec<Bytes> {
        self.captured
            .as_ref()
            .and_then(|c| c.lock().ok().map(|g| g.clone()))
            .unwrap_or_default()
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn stats(&self) -> MockValidatorSnapshot {
        self.stats.snapshot()
    }

    pub fn udp_stats(&self) -> UdpStatsSnapshot {
        self.socket.stats().snapshot()
    }

    pub fn reset_udp_stats(&self) {
        self.socket.stats().reset();
    }

    pub fn set_target_txs(&self, target: u64) {
        self.target_txs.store(target, Ordering::Relaxed);
        if self.stats.valid_txs.load(Ordering::Relaxed) >= target {
            self.done_notify.notify_waiters();
        }
    }

    pub async fn wait_until_valid_txs(&self, target: u64, timeout: Duration) -> bool {
        self.set_target_txs(target);
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if self.stats.valid_txs.load(Ordering::Relaxed) >= target {
                return true;
            }
            let notified = self.done_notify.notified();
            if self.stats.valid_txs.load(Ordering::Relaxed) >= target {
                return true;
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return self.stats.valid_txs.load(Ordering::Relaxed) >= target;
            }
        }
    }

    pub async fn wait_until_streams_received(&self, target: u64, timeout: Duration) -> bool {
        self.target_streams.store(target, Ordering::Relaxed);
        if self.stats.streams_received.load(Ordering::Relaxed) >= target {
            self.streams_notify.notify_waiters();
            return true;
        }
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if self.stats.streams_received.load(Ordering::Relaxed) >= target {
                return true;
            }
            let notified = self.streams_notify.notified();
            if self.stats.streams_received.load(Ordering::Relaxed) >= target {
                return true;
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return self.stats.streams_received.load(Ordering::Relaxed) >= target;
            }
        }
    }

    pub fn shutdown(&self) {
        self.endpoint.close(0u32.into(), b"done");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::txv1::{TxV1Config, generate_v1_batch_parallel};
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;

    #[tokio::test]
    async fn quic_e2e_4kb_txv1_over_macos_sendmsg_x() {
        let validator = MockTpuValidator::start(true).unwrap();
        let pool = JetQuicPool::new(QuicPoolConfig::local_bench(2)).unwrap();

        let prewarm = pool.prewarm_peer(validator.addr(), 2).await;
        assert_eq!(prewarm.connected_endpoints, 2);

        // Reset UDP counters after handshake to measure pure 4 KB txv1 data plane batching.
        pool.reset_udp_stats();
        validator.reset_udp_stats();

        let payer = SigningKey::generate(&mut OsRng);
        let batch = generate_v1_batch_parallel(
            &payer,
            [0x11; 32],
            [0x22; 32],
            &[],
            TxV1Config::default(),
            128,
            MAX_TX_V1_SIZE,
            0,
        )
        .unwrap();

        let mut tasks = Vec::with_capacity(batch.len());
        for tx in batch {
            let p = pool.clone();
            let addr = validator.addr();
            tasks.push(tokio::spawn(async move {
                p.send_tx_to_peer(addr, tx.raw).await.unwrap();
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }

        let arrived = validator
            .wait_until_valid_txs(128, Duration::from_secs(5))
            .await;
        assert!(arrived, "validator stats: {:?}", validator.stats());

        let vstats = validator.stats();
        assert_eq!(vstats.valid_txs, 128);
        assert_eq!(vstats.invalid_txs, 0);
        assert_eq!(vstats.bytes_received, 128 * 4096);

        let ustats = pool.udp_stats_snapshot();
        assert!(
            ustats.datagrams_per_syscall() > 1.0,
            "expected multi-datagram sendmsg_x batching, got {:?}",
            ustats
        );

        pool.close_all();
        validator.shutdown();
    }
}
