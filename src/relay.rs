use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use arc_swap::ArcSwap;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};

use crate::filter::{FilterRejectReason, TxAllowlistFilter};
use crate::macos_udp::UdpStatsSnapshot;
use crate::quic::{JetQuicPool, MockTpuValidator, QuicPoolConfig};
use crate::rpc_control::{
    ClusterTopologySnapshot, ControlPlaneConfig, RpcControlClient, spawn_background_control_plane,
};
use crate::txv1::MAX_TX_V1_SIZE;

const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);
const MOCK_DELIVERY_WAIT_TIMEOUT: Duration = Duration::from_secs(5);

/// Operating mode for the HTTP-to-QUIC TPU relay.
#[derive(Debug, Clone)]
pub enum RelayModeConfig {
    /// Spin up N local mock Solana TPU QUIC leaders on 127.0.0.1 for 0-SOL E2E testing.
    LocalMock { validators: usize },
    /// Connect to Solana mainnet RPC control plane for leader schedule + QUIC warmup.
    /// Live QUIC transaction sending is strictly gated behind `confirm_mainnet_send`.
    Mainnet {
        rpc_url: String,
        confirm_mainnet_send: bool,
        lookahead_slots: u64,
        prefer_forwards: bool,
    },
}

/// Configuration for `RelayServer`.
#[derive(Debug, Clone)]
pub struct RelayConfig {
    pub bind: SocketAddr,
    pub mode: RelayModeConfig,
    pub endpoints: usize,
    pub fanout: usize,
    pub concurrency: usize,
    pub max_batch: usize,
    pub max_body_bytes: usize,
    pub max_inflight_requests: usize,
    /// Enable capturing received raw tx bytes inside local mock leaders (used by tests).
    pub capture_mock_payloads: bool,
}

impl RelayConfig {
    pub fn local_mock(bind: SocketAddr, validators: usize) -> Self {
        Self {
            bind,
            mode: RelayModeConfig::LocalMock { validators },
            endpoints: 8,
            fanout: 4,
            concurrency: 256,
            max_batch: 512,
            max_body_bytes: 4_194_304,
            max_inflight_requests: 16,
            capture_mock_payloads: false,
        }
    }
}

enum RelayBackend {
    LocalMock {
        validators: Vec<MockTpuValidator>,
        addrs: Vec<SocketAddr>,
    },
    MainnetDryRun {
        topology: Arc<ArcSwap<ClusterTopologySnapshot>>,
        prefer_forwards: bool,
    },
    MainnetLive {
        topology: Arc<ArcSwap<ClusterTopologySnapshot>>,
        prefer_forwards: bool,
    },
}

impl RelayBackend {
    const fn mode_name(&self) -> &'static str {
        match self {
            Self::LocalMock { .. } => "local-mock",
            Self::MainnetDryRun { .. } => "mainnet-dry-run",
            Self::MainnetLive { .. } => "mainnet",
        }
    }
}

struct RelayState {
    bound_addr: SocketAddr,
    backend: RelayBackend,
    pool: Arc<JetQuicPool>,
    filter: TxAllowlistFilter,
    fanout: usize,
    max_batch: usize,
    max_body_bytes: usize,
    inflight_sem: Arc<Semaphore>,
    stream_sem: Arc<Semaphore>,
    total_batches: AtomicU64,
    total_txs_blasted: AtomicU64,
    total_txs_rejected: AtomicU64,
    last_dispatch_tps_bits: AtomicU64,
    last_dgrams_per_syscall_bits: AtomicU64,
}

impl RelayState {
    fn leaders_warmed(&self) -> usize {
        match &self.backend {
            RelayBackend::LocalMock { addrs, .. } => self.pool.count_warm_peers(addrs),
            RelayBackend::MainnetDryRun {
                topology,
                prefer_forwards,
            }
            | RelayBackend::MainnetLive {
                topology,
                prefer_forwards,
            } => {
                let snap = topology.load();
                let peers = snap.target_addrs(self.fanout.max(1) + 4, *prefer_forwards);
                self.pool.count_warm_peers(&peers)
            }
        }
    }

    fn total_mock_received(&self) -> u64 {
        match &self.backend {
            RelayBackend::LocalMock { validators, .. } => {
                validators.iter().map(|v| v.stats().valid_txs).sum()
            }
            RelayBackend::MainnetDryRun { .. } | RelayBackend::MainnetLive { .. } => 0,
        }
    }

    fn health_response(&self) -> HealthResponse {
        HealthResponse {
            ok: true,
            mode: self.backend.mode_name(),
            bind: self.bound_addr.to_string(),
            allowlist: self.filter.allowlist_strings(),
            leaders_warmed: self.leaders_warmed(),
            total_batches: self.total_batches.load(Ordering::Relaxed),
            total_txs_blasted: self.total_txs_blasted.load(Ordering::Relaxed),
            total_txs_rejected: self.total_txs_rejected.load(Ordering::Relaxed),
            total_mock_received: self.total_mock_received(),
            last_dispatch_tps: f64::from_bits(self.last_dispatch_tps_bits.load(Ordering::Relaxed)),
            last_datagrams_per_syscall: f64::from_bits(
                self.last_dgrams_per_syscall_bits.load(Ordering::Relaxed),
            ),
        }
    }
}

#[derive(Debug, Serialize)]
struct HealthResponse {
    ok: bool,
    mode: &'static str,
    bind: String,
    allowlist: Vec<String>,
    leaders_warmed: usize,
    total_batches: u64,
    total_txs_blasted: u64,
    total_txs_rejected: u64,
    total_mock_received: u64,
    last_dispatch_tps: f64,
    last_datagrams_per_syscall: f64,
}

#[derive(Debug, Serialize)]
struct BlastSuccessResponse {
    ok: bool,
    mode: &'static str,
    txs_blasted: usize,
    streams_ok: u64,
    streams_err: u64,
    elapsed_ms: f64,
    dispatch_tps: f64,
    stream_tps: f64,
    datagrams_sent: u64,
    sendmsg_x_calls: u64,
    datagrams_per_syscall: f64,
    mock_leaders_received: u64,
}

#[derive(Debug, Serialize)]
struct RelayErrorResponse {
    ok: bool,
    error: String,
    rejected_index: Option<usize>,
    reason: String,
    program_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct BlastJsonRequest {
    txs: Vec<String>,
}

/// Running HTTP-to-QUIC TPU relay server handle.
pub struct RelayServer {
    state: Arc<RelayState>,
    shutdown_tx: watch::Sender<bool>,
    accept_handle: tokio::task::JoinHandle<()>,
    control_plane_handle: Option<tokio::task::JoinHandle<()>>,
}

impl RelayServer {
    /// Start the HTTP relay listener, warm QUIC leader connections, and begin accepting traffic.
    pub async fn start(cfg: RelayConfig) -> Result<Self> {
        if cfg.max_batch == 0 {
            bail!("--max-batch must be >= 1");
        }
        if cfg.max_body_bytes == 0 {
            bail!("--max-body-bytes must be >= 1");
        }
        let endpoints = cfg.endpoints.max(1);
        let fanout = cfg.fanout.max(1);
        let concurrency = cfg.concurrency.max(1);
        let max_inflight = cfg.max_inflight_requests.max(1);

        let (pool, backend, control_plane_handle, shutdown_tx, shutdown_rx) = match cfg.mode {
            RelayModeConfig::LocalMock { validators: count } => {
                if count == 0 {
                    bail!("--local-mock must be >= 1");
                }
                let mut validators = Vec::with_capacity(count);
                for _ in 0..count {
                    validators.push(MockTpuValidator::start_with_capture(
                        true,
                        cfg.capture_mock_payloads,
                    )?);
                }
                let addrs: Vec<SocketAddr> = validators.iter().map(|v| v.addr()).collect();
                let pool = JetQuicPool::new(QuicPoolConfig::local_bench(endpoints))?;
                let prewarm = pool.prewarm_peers(&addrs, endpoints).await;
                let warmed = prewarm.iter().filter(|r| r.connected_endpoints > 0).count();
                if warmed == 0 {
                    bail!("failed to pre-warm any local mock QUIC leader");
                }
                // Reset post-handshake counters so blast stats measure pure data-plane traffic.
                pool.reset_udp_stats();
                for v in &validators {
                    v.reset_udp_stats();
                }
                let (tx, rx) = watch::channel(false);
                (
                    pool,
                    RelayBackend::LocalMock { validators, addrs },
                    None,
                    tx,
                    rx,
                )
            }
            RelayModeConfig::Mainnet {
                rpc_url,
                confirm_mainnet_send,
                lookahead_slots,
                prefer_forwards,
            } => {
                let rpc = Arc::new(RpcControlClient::new(rpc_url)?);
                let cluster_nodes = rpc.fetch_cluster_nodes().await?;
                let initial_snapshot = rpc
                    .refresh_snapshot(&cluster_nodes, lookahead_slots.max(4))
                    .await?;
                let pool = JetQuicPool::new(QuicPoolConfig {
                    num_endpoints: endpoints,
                    ..QuicPoolConfig::default()
                })?;

                let initial_targets = initial_snapshot.target_addrs(fanout + 2, prefer_forwards);
                if initial_targets.is_empty() {
                    bail!("no upcoming mainnet leaders resolved with a QUIC TPU address");
                }
                let _ = pool.prewarm_peers(&initial_targets, endpoints).await;

                let topology = Arc::new(ArcSwap::from_pointee(initial_snapshot));
                let (tx, rx) = watch::channel(false);
                let bg = spawn_background_control_plane(
                    rpc,
                    pool.clone(),
                    topology.clone(),
                    cluster_nodes,
                    ControlPlaneConfig {
                        lookahead_slots: lookahead_slots.max(4),
                        prewarm_fanout: fanout + 2,
                        prefer_forwards,
                        endpoints_per_peer: endpoints,
                    },
                    rx.clone(),
                );
                let backend = if confirm_mainnet_send {
                    RelayBackend::MainnetLive {
                        topology,
                        prefer_forwards,
                    }
                } else {
                    RelayBackend::MainnetDryRun {
                        topology,
                        prefer_forwards,
                    }
                };
                (pool, backend, Some(bg), tx, rx)
            }
        };

        let listener = TcpListener::bind(cfg.bind)
            .await
            .with_context(|| format!("bind HTTP relay listener on {}", cfg.bind))?;
        let bound_addr = listener.local_addr()?;

        let state = Arc::new(RelayState {
            bound_addr,
            backend,
            pool,
            filter: TxAllowlistFilter::default_iqlabs(),
            fanout,
            max_batch: cfg.max_batch,
            max_body_bytes: cfg.max_body_bytes,
            inflight_sem: Arc::new(Semaphore::new(max_inflight)),
            stream_sem: Arc::new(Semaphore::new(concurrency)),
            total_batches: AtomicU64::new(0),
            total_txs_blasted: AtomicU64::new(0),
            total_txs_rejected: AtomicU64::new(0),
            last_dispatch_tps_bits: AtomicU64::new(0.0_f64.to_bits()),
            last_dgrams_per_syscall_bits: AtomicU64::new(0.0_f64.to_bits()),
        });

        let accept_state = state.clone();
        let mut accept_shutdown = shutdown_rx;
        let accept_handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = accept_shutdown.changed() => {
                        if *accept_shutdown.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _peer)) => {
                                let _ = stream.set_nodelay(true);
                                let conn_state = accept_state.clone();
                                tokio::spawn(async move {
                                    handle_connection(stream, conn_state).await;
                                });
                            }
                            Err(e) => {
                                tracing::warn!("relay accept error: {e}");
                                tokio::time::sleep(Duration::from_millis(10)).await;
                            }
                        }
                    }
                }
            }
        });

        Ok(Self {
            state,
            shutdown_tx,
            accept_handle,
            control_plane_handle,
        })
    }

    pub fn bound_addr(&self) -> SocketAddr {
        self.state.bound_addr
    }

    pub fn mode(&self) -> &'static str {
        self.state.backend.mode_name()
    }

    pub fn allowlist(&self) -> Vec<String> {
        self.state.filter.allowlist_strings()
    }

    pub fn leaders_warmed(&self) -> usize {
        self.state.leaders_warmed()
    }

    pub fn udp_stats(&self) -> UdpStatsSnapshot {
        self.state.pool.udp_stats_snapshot()
    }

    /// Return `(streams_sent, streams_failed, conn_misses)` across the QUIC pool.
    pub fn stream_counters(&self) -> (u64, u64, u64) {
        self.state.pool.stream_counters()
    }

    /// Return `(total_streams_received, total_bytes_received)` across all local mock leaders.
    pub fn mock_total_streams_and_bytes(&self) -> (u64, u64) {
        match &self.state.backend {
            RelayBackend::LocalMock { validators, .. } => {
                let streams = validators.iter().map(|v| v.stats().streams_received).sum();
                let bytes = validators.iter().map(|v| v.stats().bytes_received).sum();
                (streams, bytes)
            }
            RelayBackend::MainnetDryRun { .. } | RelayBackend::MainnetLive { .. } => (0, 0),
        }
    }

    pub fn mock_leader_addrs(&self) -> Vec<SocketAddr> {
        match &self.state.backend {
            RelayBackend::LocalMock { addrs, .. } => addrs.clone(),
            RelayBackend::MainnetDryRun { .. } | RelayBackend::MainnetLive { .. } => Vec::new(),
        }
    }

    /// Return captured raw transaction bytes from each local mock leader (when enabled in tests).
    pub fn mock_received_raw_txs(&self) -> Vec<Vec<Bytes>> {
        match &self.state.backend {
            RelayBackend::LocalMock { validators, .. } => {
                validators.iter().map(|v| v.captured_payloads()).collect()
            }
            RelayBackend::MainnetDryRun { .. } | RelayBackend::MainnetLive { .. } => Vec::new(),
        }
    }

    /// Gracefully stop HTTP listener, background control plane, QUIC pool, and mock validators.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.accept_handle.await;
        if let Some(bg) = self.control_plane_handle {
            let _ = bg.await;
        }
        self.state.pool.close_all();
        if let RelayBackend::LocalMock { validators, .. } = &self.state.backend {
            for v in validators {
                v.shutdown();
            }
        }
    }
}

struct ParsedHttpRequest {
    method: String,
    path: String,
    content_type: Option<String>,
    body: Vec<u8>,
    keep_alive: bool,
}

enum ReadRequestError {
    Eof,
    BadRequest(&'static str),
    HeadersTooLarge,
    PayloadTooLarge(String),
    Timeout,
    Io,
}

async fn handle_connection(mut stream: TcpStream, state: Arc<RelayState>) {
    let mut buf = Vec::with_capacity(4096);

    loop {
        let req = match read_http_request(&mut stream, &mut buf, state.max_body_bytes).await {
            Ok(req) => req,
            Err(ReadRequestError::Eof | ReadRequestError::Timeout | ReadRequestError::Io) => break,
            Err(ReadRequestError::HeadersTooLarge) => {
                let body = serialize_error(
                    "request headers exceed 16 KiB limit",
                    None,
                    "HeadersTooLarge",
                    None,
                );
                let _ = write_http_response(&mut stream, 431, Some(&body), false).await;
                let _ = stream.shutdown().await;
                break;
            }
            Err(ReadRequestError::BadRequest(msg)) => {
                let body = serialize_error(msg, None, "MalformedHttpRequest", None);
                let _ = write_http_response(&mut stream, 400, Some(&body), false).await;
                let _ = stream.shutdown().await;
                break;
            }
            Err(ReadRequestError::PayloadTooLarge(msg)) => {
                let body = serialize_error(msg, None, "PayloadTooLarge", None);
                let _ = write_http_response(&mut stream, 413, Some(&body), false).await;
                let _ = stream.shutdown().await;
                tokio::time::sleep(Duration::from_millis(20)).await;
                break;
            }
        };

        let route = req.path.split('?').next().unwrap_or(req.path.as_str());
        let (status, resp_body) = match (req.method.as_str(), route) {
            ("OPTIONS", _) => (204u16, None),
            ("GET", "/health") => {
                let health = state.health_response();
                let json = serde_json::to_vec(&health).unwrap_or_else(|_| b"{}".to_vec());
                (200u16, Some(json))
            }
            ("POST", "/tpu/blast") => {
                let (st, bytes) =
                    handle_tpu_blast(&state, req.content_type.as_deref(), &req.body).await;
                (st, Some(bytes))
            }
            (_, "/health" | "/tpu/blast") => (
                405u16,
                Some(serialize_error(
                    format!("method {} not allowed on {route}", req.method),
                    None,
                    "MethodNotAllowed",
                    None,
                )),
            ),
            _ => (
                404u16,
                Some(serialize_error(
                    format!("route {route} not found"),
                    None,
                    "NotFound",
                    None,
                )),
            ),
        };

        if write_http_response(&mut stream, status, resp_body.as_deref(), req.keep_alive)
            .await
            .is_err()
        {
            break;
        }
        if !req.keep_alive {
            break;
        }
    }
}

async fn read_http_request(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    max_body_bytes: usize,
) -> Result<ParsedHttpRequest, ReadRequestError> {
    let header_end = loop {
        if let Some(pos) = find_double_crlf(buf) {
            break pos + 4;
        }
        if buf.len() > MAX_HTTP_HEADER_BYTES {
            return Err(ReadRequestError::HeadersTooLarge);
        }
        let mut tmp = [0u8; 4096];
        let n = match tokio::time::timeout(HEADER_READ_TIMEOUT, stream.read(&mut tmp)).await {
            Ok(Ok(0)) => {
                return Err(if buf.is_empty() {
                    ReadRequestError::Eof
                } else {
                    ReadRequestError::BadRequest("unexpected EOF while reading HTTP headers")
                });
            }
            Ok(Ok(n)) => n,
            Ok(Err(_)) => return Err(ReadRequestError::Io),
            Err(_) => return Err(ReadRequestError::Timeout),
        };
        buf.extend_from_slice(&tmp[..n]);
    };

    if header_end > MAX_HTTP_HEADER_BYTES {
        return Err(ReadRequestError::HeadersTooLarge);
    }

    let (method, path, content_type, content_length, is_chunked, expect_100, keep_alive) = {
        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut req = httparse::Request::new(&mut headers);
        match req.parse(&buf[..header_end]) {
            Ok(httparse::Status::Complete(parsed_len)) if parsed_len == header_end => {}
            _ => return Err(ReadRequestError::BadRequest("invalid HTTP/1.1 request")),
        }

        let method = req
            .method
            .ok_or(ReadRequestError::BadRequest("missing HTTP method"))?
            .to_string();
        let path = req
            .path
            .ok_or(ReadRequestError::BadRequest("missing HTTP path"))?
            .to_string();
        let version = req.version.unwrap_or(1);

        let mut content_type: Option<String> = None;
        let mut content_length: Option<usize> = None;
        let mut is_chunked = false;
        let mut expect_100 = false;
        let mut conn_close = false;
        let mut conn_keep_alive = false;

        for h in req.headers.iter() {
            let val = std::str::from_utf8(h.value)
                .map_err(|_| ReadRequestError::BadRequest("non-UTF8 header value"))?
                .trim();
            if h.name.eq_ignore_ascii_case("content-length") {
                let parsed = val
                    .parse::<usize>()
                    .map_err(|_| ReadRequestError::BadRequest("invalid Content-Length header"))?;
                if let Some(prev) = content_length
                    && prev != parsed
                {
                    return Err(ReadRequestError::BadRequest(
                        "conflicting Content-Length headers",
                    ));
                }
                content_length = Some(parsed);
            } else if h.name.eq_ignore_ascii_case("transfer-encoding") {
                if val.to_ascii_lowercase().contains("chunked") {
                    is_chunked = true;
                }
            } else if h.name.eq_ignore_ascii_case("content-type") {
                content_type = Some(val.to_string());
            } else if h.name.eq_ignore_ascii_case("expect") {
                if val.eq_ignore_ascii_case("100-continue") {
                    expect_100 = true;
                }
            } else if h.name.eq_ignore_ascii_case("connection") {
                let lower = val.to_ascii_lowercase();
                if lower.contains("close") {
                    conn_close = true;
                }
                if lower.contains("keep-alive") {
                    conn_keep_alive = true;
                }
            }
        }

        if is_chunked && content_length.is_some() {
            return Err(ReadRequestError::BadRequest(
                "both Transfer-Encoding and Content-Length present",
            ));
        }

        let keep_alive = if version >= 1 {
            !conn_close
        } else {
            conn_keep_alive && !conn_close
        };

        (
            method,
            path,
            content_type,
            content_length,
            is_chunked,
            expect_100,
            keep_alive,
        )
    };

    buf.drain(..header_end);

    if let Some(len) = content_length
        && len > max_body_bytes
    {
        return Err(ReadRequestError::PayloadTooLarge(format!(
            "request body size {len} exceeds max_body_bytes {max_body_bytes}"
        )));
    }

    if expect_100 && (is_chunked || content_length.unwrap_or(0) > 0) {
        stream
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .await
            .map_err(|_| ReadRequestError::Io)?;
    }

    let body = if is_chunked {
        read_chunked_body(stream, buf, max_body_bytes).await?
    } else if let Some(len) = content_length {
        read_exact_body(stream, buf, len).await?
    } else {
        Vec::new()
    };

    Ok(ParsedHttpRequest {
        method,
        path,
        content_type,
        body,
        keep_alive,
    })
}

async fn read_exact_body(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    len: usize,
) -> Result<Vec<u8>, ReadRequestError> {
    if len == 0 {
        return Ok(Vec::new());
    }
    let deadline = tokio::time::Instant::now() + BODY_READ_TIMEOUT;
    if buf.len() < len {
        buf.reserve(len - buf.len());
    }
    while buf.len() < len {
        let remaining = len - buf.len();
        let read_size = remaining.min(64 * 1024);
        let start = buf.len();
        buf.resize(start + read_size, 0);
        let res = tokio::time::timeout_at(deadline, stream.read(&mut buf[start..])).await;
        match res {
            Ok(Ok(0)) => {
                buf.truncate(start);
                return Err(ReadRequestError::BadRequest(
                    "unexpected EOF while reading request body",
                ));
            }
            Ok(Ok(n)) => {
                buf.truncate(start + n);
            }
            Ok(Err(_)) => {
                buf.truncate(start);
                return Err(ReadRequestError::Io);
            }
            Err(_) => {
                buf.truncate(start);
                return Err(ReadRequestError::Timeout);
            }
        }
    }

    let body = buf.drain(..len).collect();
    Ok(body)
}

async fn read_chunked_body(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    max_body_bytes: usize,
) -> Result<Vec<u8>, ReadRequestError> {
    let deadline = tokio::time::Instant::now() + BODY_READ_TIMEOUT;
    let mut out = Vec::new();

    loop {
        let line = read_crlf_line(stream, buf, deadline).await?;
        let size_hex = line.split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| ReadRequestError::BadRequest("invalid chunked transfer size"))?;

        if chunk_size == 0 {
            // Drain optional trailing headers up to terminating CRLF.
            loop {
                let trailer = read_crlf_line(stream, buf, deadline).await?;
                if trailer.is_empty() {
                    break;
                }
            }
            return Ok(out);
        }

        if out.len().saturating_add(chunk_size) > max_body_bytes {
            return Err(ReadRequestError::PayloadTooLarge(format!(
                "chunked body exceeds max_body_bytes {max_body_bytes}"
            )));
        }

        let need = chunk_size + 2;
        while buf.len() < need {
            let mut tmp = [0u8; 16 * 1024];
            match tokio::time::timeout_at(deadline, stream.read(&mut tmp)).await {
                Ok(Ok(0)) => {
                    return Err(ReadRequestError::BadRequest("unexpected EOF in chunk body"));
                }
                Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
                Ok(Err(_)) => return Err(ReadRequestError::Io),
                Err(_) => return Err(ReadRequestError::Timeout),
            }
        }

        if &buf[chunk_size..chunk_size + 2] != b"\r\n" {
            return Err(ReadRequestError::BadRequest("missing CRLF after chunk data"));
        }
        out.extend_from_slice(&buf[..chunk_size]);
        buf.drain(..need);
    }
}

async fn read_crlf_line(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    deadline: tokio::time::Instant,
) -> Result<String, ReadRequestError> {
    loop {
        if let Some(pos) = find_crlf(buf) {
            let line = std::str::from_utf8(&buf[..pos])
                .map_err(|_| ReadRequestError::BadRequest("invalid UTF-8 in chunk header"))?
                .to_string();
            buf.drain(..pos + 2);
            return Ok(line);
        }
        if buf.len() > 4096 {
            return Err(ReadRequestError::BadRequest("chunk line too long"));
        }
        let mut tmp = [0u8; 1024];
        match tokio::time::timeout_at(deadline, stream.read(&mut tmp)).await {
            Ok(Ok(0)) => return Err(ReadRequestError::BadRequest("unexpected EOF in chunk header")),
            Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
            Ok(Err(_)) => return Err(ReadRequestError::Io),
            Err(_) => return Err(ReadRequestError::Timeout),
        }
    }
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

async fn handle_tpu_blast(
    state: &Arc<RelayState>,
    content_type: Option<&str>,
    body: &[u8],
) -> (u16, Vec<u8>) {
    // Enforce bounded concurrent in-flight HTTP blast requests (429 if saturated).
    let Ok(_inflight_permit) = state.inflight_sem.clone().try_acquire_owned() else {
        return (
            429,
            serialize_error(
                "relay saturated: too many concurrent blast requests",
                None,
                "RateLimited",
                None,
            ),
        );
    };

    if body.len() > state.max_body_bytes {
        return (
            413,
            serialize_error(
                format!(
                    "request body size {} exceeds max_body_bytes {}",
                    body.len(),
                    state.max_body_bytes
                ),
                None,
                "PayloadTooLarge",
                None,
            ),
        );
    }

    let txs = match decode_blast_payload(content_type, body, state.max_batch) {
        Ok(txs) => txs,
        Err((status, err_body)) => {
            state.total_txs_rejected.fetch_add(1, Ordering::Relaxed);
            return (status, err_body);
        }
    };

    // Validate EVERY tx in the batch through filter.rs BEFORE sending ANY datagram.
    if let Err((rejected_index, rejection)) = state.filter.validate_batch(&txs) {
        state
            .total_txs_rejected
            .fetch_add(txs.len() as u64, Ordering::Relaxed);
        let status = rejection.reason.http_status_code();
        let reason_str = serde_json::to_value(rejection.reason)
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_else(|| format!("{:?}", rejection.reason));
        return (
            status,
            serialize_error(
                format!("transaction {rejected_index} rejected: {}", rejection.message),
                Some(rejected_index),
                reason_str,
                rejection.program_id,
            ),
        );
    }

    let txs_count = txs.len();

    match &state.backend {
        RelayBackend::LocalMock { validators, addrs } => {
            let effective_fanout = state.fanout.clamp(1, addrs.len());
            let udp_before = state.pool.udp_stats_snapshot();
            let before_streams: Vec<u64> = validators
                .iter()
                .map(|v| v.stats().streams_received)
                .collect();
            let before_valid: Vec<u64> = validators.iter().map(|v| v.stats().valid_txs).collect();

            // Re-prewarm any local mock leader whose connection closed after long idle.
            if state.pool.count_warm_peers(addrs) < addrs.len() {
                let _ = state
                    .pool
                    .prewarm_peers(addrs, state.pool.num_endpoints())
                    .await;
            }

            let t0 = Instant::now();
            let mut handles = Vec::with_capacity(txs_count * effective_fanout);
            for (tx_idx, tx) in txs.into_iter().enumerate() {
                for f in 0..effective_fanout {
                    let v_idx = (tx_idx + f) % addrs.len();
                    let peer = addrs[v_idx];
                    let permit = match state.stream_sem.clone().acquire_owned().await {
                        Ok(p) => p,
                        Err(_) => continue,
                    };
                    let pool = state.pool.clone();
                    let payload = tx.clone();
                    handles.push(tokio::spawn(async move {
                        let ok = pool.send_tx_to_peer(peer, payload).await.is_ok();
                        drop(permit);
                        (v_idx, ok)
                    }));
                }
            }

            let mut streams_ok = 0u64;
            let mut streams_err = 0u64;
            let mut per_validator_ok = vec![0u64; validators.len()];
            for h in handles {
                if let Ok((v_idx, ok)) = h.await {
                    if ok {
                        streams_ok += 1;
                        per_validator_ok[v_idx] += 1;
                    } else {
                        streams_err += 1;
                    }
                } else {
                    streams_err += 1;
                }
            }

            // Wait for local mock leaders to finish receiving and Ed25519-verifying all streams.
            for (idx, v) in validators.iter().enumerate() {
                if per_validator_ok[idx] > 0 {
                    let target = before_streams[idx] + per_validator_ok[idx];
                    let _ = v
                        .wait_until_streams_received(target, MOCK_DELIVERY_WAIT_TIMEOUT)
                        .await;
                }
            }

            let elapsed = t0.elapsed();
            let elapsed_ms = elapsed.as_secs_f64() * 1000.0;
            let secs = elapsed.as_secs_f64().max(1e-9);
            let dispatch_tps = txs_count as f64 / secs;
            let stream_tps = streams_ok as f64 / secs;

            let udp_after = state.pool.udp_stats_snapshot();
            let datagrams_sent = udp_after
                .datagrams_sent
                .saturating_sub(udp_before.datagrams_sent);
            let sendmsg_x_calls = udp_after
                .sendmsg_x_calls
                .saturating_sub(udp_before.sendmsg_x_calls);
            let datagrams_per_syscall = if sendmsg_x_calls == 0 {
                0.0
            } else {
                datagrams_sent as f64 / sendmsg_x_calls as f64
            };

            let mock_leaders_received: u64 = validators
                .iter()
                .enumerate()
                .map(|(i, v)| v.stats().valid_txs.saturating_sub(before_valid[i]))
                .sum();

            state.total_batches.fetch_add(1, Ordering::Relaxed);
            state
                .total_txs_blasted
                .fetch_add(txs_count as u64, Ordering::Relaxed);
            state
                .last_dispatch_tps_bits
                .store(dispatch_tps.to_bits(), Ordering::Relaxed);
            state
                .last_dgrams_per_syscall_bits
                .store(datagrams_per_syscall.to_bits(), Ordering::Relaxed);

            let resp = BlastSuccessResponse {
                ok: true,
                mode: state.backend.mode_name(),
                txs_blasted: txs_count,
                streams_ok,
                streams_err,
                elapsed_ms,
                dispatch_tps,
                stream_tps,
                datagrams_sent,
                sendmsg_x_calls,
                datagrams_per_syscall,
                mock_leaders_received,
            };
            (
                200,
                serde_json::to_vec(&resp).unwrap_or_else(|_| b"{\"ok\":true}".to_vec()),
            )
        }
        RelayBackend::MainnetDryRun { .. } => {
            // Strictly gated: zero mainnet QUIC streams or datagrams sent without --confirm-mainnet-send.
            state.total_batches.fetch_add(1, Ordering::Relaxed);
            let resp = BlastSuccessResponse {
                ok: true,
                mode: state.backend.mode_name(),
                txs_blasted: 0,
                streams_ok: 0,
                streams_err: 0,
                elapsed_ms: 0.0,
                dispatch_tps: 0.0,
                stream_tps: 0.0,
                datagrams_sent: 0,
                sendmsg_x_calls: 0,
                datagrams_per_syscall: 0.0,
                mock_leaders_received: 0,
            };
            (
                200,
                serde_json::to_vec(&resp).unwrap_or_else(|_| b"{\"ok\":true}".to_vec()),
            )
        }
        RelayBackend::MainnetLive {
            topology,
            prefer_forwards,
        } => {
            let snap = topology.load();
            let targets = snap.target_addrs(state.fanout.max(1), *prefer_forwards);
            if targets.is_empty() {
                return (
                    503,
                    serialize_error(
                        "no upcoming mainnet leaders resolved with QUIC TPU addresses",
                        None,
                        "NoWarmLeaders",
                        None,
                    ),
                );
            }

            let udp_before = state.pool.udp_stats_snapshot();
            let t0 = Instant::now();
            let mut handles = Vec::with_capacity(txs_count * targets.len());

            for tx in txs {
                for &peer in &targets {
                    let permit = match state.stream_sem.clone().acquire_owned().await {
                        Ok(p) => p,
                        Err(_) => continue,
                    };
                    let pool = state.pool.clone();
                    let payload = tx.clone();
                    handles.push(tokio::spawn(async move {
                        let ok = pool.send_tx_to_peer(peer, payload).await.is_ok();
                        drop(permit);
                        ok
                    }));
                }
            }

            let mut streams_ok = 0u64;
            let mut streams_err = 0u64;
            for h in handles {
                match h.await {
                    Ok(true) => streams_ok += 1,
                    _ => streams_err += 1,
                }
            }

            let elapsed = t0.elapsed();
            let elapsed_ms = elapsed.as_secs_f64() * 1000.0;
            let secs = elapsed.as_secs_f64().max(1e-9);
            let dispatch_tps = txs_count as f64 / secs;
            let stream_tps = streams_ok as f64 / secs;

            let udp_after = state.pool.udp_stats_snapshot();
            let datagrams_sent = udp_after
                .datagrams_sent
                .saturating_sub(udp_before.datagrams_sent);
            let sendmsg_x_calls = udp_after
                .sendmsg_x_calls
                .saturating_sub(udp_before.sendmsg_x_calls);
            let datagrams_per_syscall = if sendmsg_x_calls == 0 {
                0.0
            } else {
                datagrams_sent as f64 / sendmsg_x_calls as f64
            };

            state.total_batches.fetch_add(1, Ordering::Relaxed);
            state
                .total_txs_blasted
                .fetch_add(txs_count as u64, Ordering::Relaxed);
            state
                .last_dispatch_tps_bits
                .store(dispatch_tps.to_bits(), Ordering::Relaxed);
            state
                .last_dgrams_per_syscall_bits
                .store(datagrams_per_syscall.to_bits(), Ordering::Relaxed);

            let resp = BlastSuccessResponse {
                ok: true,
                mode: state.backend.mode_name(),
                txs_blasted: txs_count,
                streams_ok,
                streams_err,
                elapsed_ms,
                dispatch_tps,
                stream_tps,
                datagrams_sent,
                sendmsg_x_calls,
                datagrams_per_syscall,
                mock_leaders_received: 0,
            };
            (
                200,
                serde_json::to_vec(&resp).unwrap_or_else(|_| b"{\"ok\":true}".to_vec()),
            )
        }
    }
}

fn decode_blast_payload(
    content_type: Option<&str>,
    body: &[u8],
    max_batch: usize,
) -> Result<Vec<Bytes>, (u16, Vec<u8>)> {
    let media_type = content_type
        .and_then(|ct| ct.split(';').next())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();

    match media_type.as_str() {
        "application/octet-stream" => decode_binary_bundle(body, max_batch),
        "application/json" => decode_json_batch(body, max_batch),
        _ => Err((
            415,
            serialize_error(
                "unsupported Content-Type: expected application/octet-stream or application/json",
                None,
                "UnsupportedMediaType",
                None,
            ),
        )),
    }
}

/// Decode a length-prefixed binary bundle: repeated `[u16 LE len][raw tx bytes]`.
pub fn decode_binary_bundle(body: &[u8], max_batch: usize) -> Result<Vec<Bytes>, (u16, Vec<u8>)> {
    if body.is_empty() {
        return Err((
            400,
            serialize_error("empty binary transaction bundle", None, "EmptyBatch", None),
        ));
    }

    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < body.len() {
        let tx_index = out.len();
        if tx_index >= max_batch {
            return Err((
                400,
                serialize_error(
                    format!("batch exceeds max_batch limit of {max_batch} transactions"),
                    Some(tx_index),
                    "BatchTooLarge",
                    None,
                ),
            ));
        }
        if pos + 2 > body.len() {
            return Err((
                400,
                serialize_error(
                    "truncated u16 length prefix in binary bundle",
                    Some(tx_index),
                    "MalformedTransaction",
                    None,
                ),
            ));
        }
        let frame_len = u16::from_le_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        if frame_len == 0 {
            return Err((
                400,
                serialize_error(
                    "zero-length transaction frame in binary bundle",
                    Some(tx_index),
                    "MalformedTransaction",
                    None,
                ),
            ));
        }
        if frame_len > MAX_TX_V1_SIZE {
            return Err((
                413,
                serialize_error(
                    format!("transaction frame size {frame_len} exceeds max {MAX_TX_V1_SIZE} bytes"),
                    Some(tx_index),
                    format!("{:?}", FilterRejectReason::OversizedTransaction),
                    None,
                ),
            ));
        }
        if pos + frame_len > body.len() {
            return Err((
                400,
                serialize_error(
                    "truncated transaction frame in binary bundle",
                    Some(tx_index),
                    "MalformedTransaction",
                    None,
                ),
            ));
        }
        out.push(Bytes::copy_from_slice(&body[pos..pos + frame_len]));
        pos += frame_len;
    }

    Ok(out)
}

fn decode_json_batch(body: &[u8], max_batch: usize) -> Result<Vec<Bytes>, (u16, Vec<u8>)> {
    let parsed: BlastJsonRequest = serde_json::from_slice(body).map_err(|e| {
        (
            400,
            serialize_error(
                format!("invalid JSON body (expected {{\"txs\": [\"<base64>\", ...]}}): {e}"),
                None,
                "MalformedTransaction",
                None,
            ),
        )
    })?;

    if parsed.txs.is_empty() {
        return Err((
            400,
            serialize_error("txs array must not be empty", None, "EmptyBatch", None),
        ));
    }
    if parsed.txs.len() > max_batch {
        return Err((
            400,
            serialize_error(
                format!(
                    "batch of {} transactions exceeds max_batch limit {max_batch}",
                    parsed.txs.len()
                ),
                Some(max_batch),
                "BatchTooLarge",
                None,
            ),
        ));
    }

    let mut out = Vec::with_capacity(parsed.txs.len());
    for (idx, b64) in parsed.txs.iter().enumerate() {
        let raw = BASE64_STANDARD.decode(b64.trim()).map_err(|e| {
            (
                400,
                serialize_error(
                    format!("invalid base64 transaction at index {idx}: {e}"),
                    Some(idx),
                    "MalformedTransaction",
                    None,
                ),
            )
        })?;
        out.push(Bytes::from(raw));
    }
    Ok(out)
}

/// Encode a slice of raw wire transactions into a length-prefixed `[u16 LE len][bytes]` bundle.
pub fn encode_binary_bundle(txs: &[Bytes]) -> Result<Vec<u8>> {
    let total: usize = txs.iter().map(|t| 2 + t.len()).sum();
    let mut buf = Vec::with_capacity(total);
    for tx in txs {
        let len = u16::try_from(tx.len())
            .with_context(|| format!("tx len {} exceeds u16::MAX", tx.len()))?;
        buf.extend_from_slice(&len.to_le_bytes());
        buf.extend_from_slice(tx);
    }
    Ok(buf)
}

fn serialize_error(
    error: impl Into<String>,
    rejected_index: Option<usize>,
    reason: impl Into<String>,
    program_id: Option<String>,
) -> Vec<u8> {
    let resp = RelayErrorResponse {
        ok: false,
        error: error.into(),
        rejected_index,
        reason: reason.into(),
        program_id,
    };
    serde_json::to_vec(&resp).unwrap_or_else(|_| b"{\"ok\":false}".to_vec())
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    }
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    body: Option<&[u8]>,
    keep_alive: bool,
) -> std::io::Result<()> {
    let phrase = reason_phrase(status);
    let conn = if keep_alive { "keep-alive" } else { "close" };
    let len = body.map_or(0, <[u8]>::len);

    let mut head = String::with_capacity(256);
    head.push_str(&format!("HTTP/1.1 {status} {phrase}\r\n"));
    if body.is_some() {
        head.push_str("Content-Type: application/json\r\n");
    }
    head.push_str(&format!("Content-Length: {len}\r\n"));
    head.push_str("Access-Control-Allow-Origin: *\r\n");
    head.push_str("Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n");
    head.push_str("Access-Control-Allow-Headers: Content-Type, Authorization, X-Requested-With\r\n");
    head.push_str("Access-Control-Max-Age: 86400\r\n");
    head.push_str(&format!("Connection: {conn}\r\n\r\n"));

    stream.write_all(head.as_bytes()).await?;
    if let Some(b) = body
        && !b.is_empty()
    {
        stream.write_all(b).await?;
    }
    stream.flush().await
}
