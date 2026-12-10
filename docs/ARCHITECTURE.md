# `sol-quic-jet`: Architecture & Deployment Plan

> **Context:** Addresses the write-path RPC bottleneck identified in [IQCoreTeam/iq6900#3](https://github.com/IQCoreTeam/iq6900/issues/3) (Model B deterministic browser burner signing 4 KB `txv1` chunks with zero server custody).
>
> **Scope:** Stateless, IQLabs-only HTTP-to-QUIC Solana TPU sender and optional bounded staging sidecar (`sol-quic-jet`), modeled after `rpcpool/yellowstone-jet` with Darwin `sendmsg_x` / `recvmsg_x` batched UDP I/O.

---

## 1. Context: The Model B Write Bottleneck (`iq6900#3`)

Model B keeps full custody on the client: a deterministic browser burner wallet signs `txv1` 4 KB chunks (`post_chunk`) locally and never hands private keys or SOL to a server.

Shipping large media under Model B hits a hard JSON-RPC ceiling:

1. A `24.53 MiB` `1080p` video requires `9,527` `base64` chunk transactions (`txv1`, up to `4,096 B` each).
2. Submitting `9,527` chunks through JSON-RPC `sendTransaction` exhausts public RPC rate limits (`HTTP 429`) and forces either user-supplied paid RPC keys or centralized server upload queues.
3. Even after chunks land on-chain, cold gateway assembly without local staging must call `getTransaction` once per chunk (`9,527` reads -> Cloudflare `HTTP 524` timeout).

`sol-quic-jet` implements the orthogonal, non-custodial speed lane outlined in `iq6900#3`:

- Clients keep signing transactions locally in the browser and post raw signed wire bytes to `POST /tpu/blast`.
- `TxAllowlistFilter` validates structure, program allowlist (`9KLLchQVJpGkw4jPuUmnvqESdR7mtNCYr3qS4iQLabs` required, `ComputeBudget111111111111111111111111111111` optional), rejects `v0` ALT transactions (`0x80`), and verifies every Ed25519 signature via `ed25519-dalek` before any UDP packet or staged file is written.
- Validated transactions are blasted over pre-warmed `quinn` QUIC unidirectional streams (`ALPN solana-tpu`) straight to upcoming Solana validator leaders with **zero RPC `sendTransaction` calls** on the hotpath.
- When `--stage-dir` is enabled, validated `post_chunk` raw signed transactions are atomically staged on local disk so a co-located `iq-gateway` can perform Verified Staged Ingest without per-chunk `getTransaction` reads.

---

## 2. Deployment Options Side by Side

There are three ways to ship browser write-path transport for Model B uploads. No decision is forced here on purpose; the options sit side by side with their concrete operational trade-offs.

| Property | Option A: Direct Browser JSON-RPC | Option B: Gateway HTTP Sidecar (`sol-quic-jet`) | Option C: Embedded Rust TPU (`vibestack-rust`) |
|---|---|---|---|
| Server custody | None (Model B burner) | None (Model B burner) | None (Model B burner) |
| RPC `sendTransaction` calls (`24.53 MiB`) | `9,527` (hits `HTTP 429` on public RPC) | **`0`** (background control-plane topology only) | **`0`** (background control-plane topology only) |
| Process topology | 0 extra processes | 2 processes (`iq-gateway` + `sol-quic-jet` via `IQ_TPU_RELAY_URL`) | 1 single native binary (`7.71 MiB`, `0` localhost hop) |
| Abuse protection | Relies on upstream RPC key / quota | `TxAllowlistFilter` (`ed25519-dalek`, IQLabs-only, `403` on `v0`/non-IQ) | Unified `TxAllowlistFilter` in-process (`#![forbid(unsafe_code)]`) |
| Verified Staged Ingest synergy | None (cold `getTransaction` per chunk) | Optional `--stage-dir` shared with Bun/TS `iq-gateway` | Direct in-process staging inside one binary |
| OS portability today | Any browser | macOS Darwin `sendmsg_x` fast path (`#[cfg(target_os = "macos")]`) + portable `quinn-udp` standard-UDP fallback on Linux/non-macOS | Cross-platform `quinn-udp` out of the box |
| Review & migration footprint | Baseline (no server change) | Small incremental PR on Bun/TS `iq-gateway` + opt-in sidecar | Full Rust gateway adoption |

---

## 3. Data Flow & Architecture Diagrams

### 3.1 System Topology (Control Plane vs Zero-RPC Send Hotpath)

```mermaid
flowchart LR
    B["Browser (Model B Burner)\nSigns txv1 4 KB chunks locally\n0 server custody"] -->|"POST /tpu/blast\nLength-prefixed wire bytes\nor JSON base64 (<= 4 MiB)"| HTTP["HTTP/1.1 Relay\nsrc/relay.rs"]
    HTTP --> F["TxAllowlistFilter\nsrc/filter.rs (ed25519-dalek)\nIQLabs program only\n403 on v0 ALT / non-IQ / bad sig"]
    F --> D["RecentSigDedup\n65,536 entries / 2s TTL"]
    D -.->|"Optional --stage-dir\nAtomic .tmp -> rename"| ST["Bounded Stage Dir\nstageDir/sessionPda/index.tx\n20k files / 128 MiB cap"]
    D --> Q["JetQuicPool\nsrc/quic.rs (ArcSwap)\nMulti-endpoint TLS 1.3"]
    Q --> U["MacOsBatchUdpSocket\nsrc/macos_udp.rs\nDarwin sendmsg_x or portable quinn-udp"]
    U -->|"0 RPC send calls\nALPN solana-tpu"| V["Solana Validator TPU\nUpcoming Leader Schedule"]
    CP["RpcControlClient\nsrc/rpc_control.rs\nBackground topology + pre-warm"] -.->|"Wait-free ArcSwap\nsnapshot publish"| Q
```

### 3.2 Request & Verification Sequence (`POST /tpu/blast`)

```mermaid
sequenceDiagram
    participant B as Browser (Model B Burner)
    participant R as sol-quic-jet (/tpu/blast)
    participant F as TxAllowlistFilter (ed25519-dalek)
    participant S as ChunkStageStore (Stage Dir)
    participant Q as JetQuicPool + sendmsg_x
    participant V as Solana Validator TPU

    B->>B: 1. Sign txv1 4 KB post_chunk batch locally
    B->>R: 2. POST /tpu/blast ([u16 LE len][raw tx] bundle, <= 4 MiB)
    R->>F: 3. Atomic batch validation (structure + allowlist + Ed25519)
    alt Any tx is v0 ALT, non-IQLabs, or invalid Ed25519
        F-->>B: HTTP 403 Forbidden (0 UDP packets sent, 0 bytes staged)
    else All txs valid IQLabs instructions
        R->>R: 4. Filter recent duplicate signatures (2s TTL)
        opt --stage-dir enabled & post_chunk instruction matched
            R->>S: 5. Atomic write .tmp -> sessionPda/index.tx
        end
        R->>Q: 6. Load wait-free ArcSwap leader snapshot
        Q->>V: 7. open_uni -> write_chunk -> finish via Darwin sendmsg_x
        R-->>B: HTTP 200 OK (txs_blasted, txs_staged, dispatch_tps, sendmsg_x_calls)
    end
```

---

## 4. Exact CLI, Wire, and HTTP Contract

### 4.1 CLI Subcommands (`src/main.rs`)

| Subcommand | Purpose | Key Flags & Safety Gates |
|---|---|---|
| `bench` | Local 4 KB `txv1` QUIC + `sendmsg_x` / `recvmsg_x` benchmark (`0` mainnet traffic) | `--count` (`5000`), `--tx-size` (`4096`), `--endpoints` (`5`), `--validators` (`2`), `--fanout` (`1`), `--concurrency` (`256`), `--skip-verify`, `--raw-syscall-datagrams` (`16384`) |
| `probe-mainnet` | Read-only mainnet topology check and QUIC TLS 1.3 pre-warm (`0` txs sent) | `--rpc-url`, `--lookahead-slots` (`32`), `--leaders` (`6`), `--endpoints` (`2`), `--prefer-forwards` |
| `send-mainnet` | Direct-to-leader parallel 4 KB QUIC sender | **Fail-closed:** refuses immediately without `--confirm-mainnet-send`. Inputs: `--raw-tx-path` or `--keypair` + `--program-id`. Tuning: `--endpoints` (`5`), `--fanout` (`4`), `--concurrency` (`64`), `--lookahead-slots` (`32`), `--prefer-forwards` |
| `relay` | Stateless IQLabs-only HTTP-to-QUIC TPU relay server | `--bind` (`127.0.0.1:4899`), `--local-mock N`, `--surfpool-rpc <loopback-http>`, `--confirm-mainnet-send`, `--endpoints` (`8`), `--fanout` (`4`), `--concurrency` (`256`), `--max-batch` (`512`), `--max-body-bytes` (`4194304`), `--max-inflight-requests` (`16`), `--stage-dir`, `--stage-max-files` (`20000`), `--stage-max-bytes` (`134217728`), `--dedup-ttl-ms` (`2000`), `--dedup-max-entries` (`65536`) |

Mutually exclusive relay mode rules (enforced at startup in `src/main.rs`):

- `--local-mock N` (`mode: "local-mock"`): spins up `N` local `MockTpuValidator` QUIC servers on `127.0.0.1` for 0-SOL E2E tests.
- `--surfpool-rpc <url>` (`mode: "surfpool-rpc"`): strictly validates plain `http://` loopback host (`127.0.0.1`, `::1`, or `localhost`, no credentials) and forwards validated txs to local Surfpool JSON-RPC.
- Mainnet default without `--confirm-mainnet-send` (`mode: "mainnet-dry-run"`): pre-warms leader QUIC connections and runs full filter validation, but dispatches **0** mainnet packets and stages **0** files.
- Mainnet armed with `--confirm-mainnet-send` (`mode: "mainnet"`): dispatches live QUIC streams to upcoming mainnet leaders.

### 4.2 HTTP Endpoints (`src/relay.rs`)

| Route | Request Contract | Response / Status Codes |
|---|---|---|
| `GET /health` | Empty body | `200 OK` JSON: `ok`, `mode`, `bind`, `allowlist`, `leaders_warmed`, `total_batches`, `total_txs_blasted`, `total_txs_rejected`, `total_txs_deduped`, `total_txs_staged`, `total_stage_quota_drops`, `stage_enabled`, `staged_files`, `staged_bytes`, `total_mock_received`, `last_dispatch_tps`, `last_datagrams_per_syscall` |
| `POST /tpu/blast` | `application/octet-stream`: repeated `[u16 LE len][raw tx bytes]` frames; OR `application/json`: `{"txs": ["<base64>", ...]}`. Bounded by `max_body_bytes` (default `4 MiB`) and `max_batch` (default `512`). | `200 OK` JSON: `ok`, `mode`, `txs_blasted`, `txs_deduped`, `txs_staged`, `streams_ok`, `streams_err`, `elapsed_ms`, `dispatch_tps`, `stream_tps`, `datagrams_sent`, `sendmsg_x_calls`, `datagrams_per_syscall`, `mock_leaders_received` |
| `OPTIONS *` | CORS preflight | `204 No Content` with `Access-Control-Allow-Origin: *`, `Access-Control-Allow-Methods: GET, POST, OPTIONS` |

Error status codes (JSON body `{ ok: false, error, rejected_index, reason, program_id }`):

- `400 Bad Request`: malformed HTTP, empty batch, `BatchTooLarge`, invalid base64, truncated frame, `MalformedTransaction`.
- `403 Forbidden`: `NonAllowlistedProgram`, `V0AltUnsupported` (`0x80` message prefix), `NoIqlabsInstruction`, `InvalidSignature` (failed `ed25519-dalek` verify). Atomic per batch: one failing tx rejects the whole batch with **0** datagrams sent and **0** files staged.
- `404 Not Found` / `405 Method Not Allowed`: unknown path or unsupported HTTP verb.
- `413 Payload Too Large`: request body exceeds `max_body_bytes` (`4 MiB`), or tx exceeds `4,096 B` (`txv1`) / `1,232 B` (legacy).
- `415 Unsupported Media Type`: `Content-Type` is neither `application/octet-stream` nor `application/json`.
- `429 Too Many Requests`: `max_inflight_requests` semaphore (default `16`) saturated.
- `431 Request Header Fields Too Large`: HTTP header block exceeds `16 KiB`.
- `503 Service Unavailable`: `NoWarmLeaders` in live mainnet mode.

### 4.3 Allowlist, Wire & Staging Invariants (`src/filter.rs`, `src/relay.rs`)

- **Required program (at least 1 instruction):** `9KLLchQVJpGkw4jPuUmnvqESdR7mtNCYr3qS4iQLabs`.
- **Optional helper program:** `ComputeBudget111111111111111111111111111111`.
- **Accepted wire formats:** SIMD-0296 / SIMD-0385 `txv1` (`0x81`, up to `4,096 B`, trailing signatures) and legacy Solana wire format (up to `1,232 B`). Solana `v0` ALT (`0x80`) is unconditionally rejected with `403` because Address Lookup Tables can hide arbitrary program IDs off-packet.
- **Stage directory layout (`ChunkStageStore`):** matches `POST_CHUNK_DISCRIMINATOR = [209, 8, 101, 123, 165, 205, 108, 54]`, validates base58 `session_pda` (`<= 64` chars) and `index < 100,000`, reserves quota under mutex (`20,000` files / `128 MiB` default, `15 min` stale TTL), writes to `.<index>.<pid>.<seq>.tmp`, and atomically renames to `<stage_dir>/<session_pda>/<index>.tx`.

---

## 5. Verified Benchmarks

| Surface | Measured Result | Conditions |
|---|---|---|
| Live Mainnet `1080p` SolTube (`ILLIT - You're Under Arrest`, `24.53 MiB`) | **`9,527 / 9,527`** `txv1` chunks in `174.2 s`, `0` errors, peak **`117,366 TPS`** (`117k TPS`), `0.056649 SOL`, **`0` RPC send calls** | Direct QUIC TPU send, `gateway.iqlabs.dev/media/2A4ey3od...` verified byte-exact via `HTTP 206` |
| Local Chromium Browser -> Relay (`--local-mock`, `0 SOL`) | **`16,975 TPS`** (`33.9 ms`), forged non-IQLabs tx rejected with **`HTTP 403`** | Model B browser burner signing 4 KB `txv1` batches into `sol-quic-jet relay` |
| Local Darwin `sendmsg_x` / `recvmsg_x` QUIC transport | Up to `64` datagrams/syscall, `8 MiB` `SO_SNDBUF`/`SO_RCVBUF`, `IP_DONTFRAG`, zero hotpath allocations | Verified via `sol-quic-jet bench` and `tests/safety_and_bench.rs` |

---

## 6. File Map

| Path | Responsibility |
|---|---|
| `src/main.rs` | Clap CLI (`bench`, `probe-mainnet`, `send-mainnet`, `relay`), `--confirm-mainnet-send` safety gate, mutually exclusive mode checks, SIGINT/SIGTERM handling |
| `src/lib.rs` | Library module exports (`bench`, `filter`, `identity`, `macos_udp`, `quic`, `relay`, `rpc_control`, `txv1`) |
| `src/macos_udp.rs` | `#[cfg(target_os = "macos")]` custom `quinn::AsyncUdpSocket` over Darwin `sendmsg_x` / `recvmsg_x` (`msghdr_x` ARM64 ABI checks, `AsyncFd`, `8 MiB` buffers) + `#[cfg(not(target_os = "macos"))]` portable `quinn-udp` standard-UDP fallback |
| `src/identity.rs` | Random Ed25519 identity generator, byte-exact 249-byte Solana X.509 cert + 48-byte PKCS#8 key, X25519-only `ring` TLS 1.3 provider, ALPN `solana-tpu`, SNI `{ip}.{port}.sol` |
| `src/quic.rs` | `JetQuicPool` (`send_fairness(false)`, GSO enabled, wait-free `ArcSwap` warm-connection snapshots, fire-and-forget `open_uni` -> `write_chunk` -> `finish`) and `MockTpuValidator` |
| `src/txv1.rs` | SIMD-0296 / SIMD-0385 `txv1` serializer & parser (`<= 4,096 B`), parallel `rayon` batch signing, Ed25519 signature verifier, length-prefixed bundle loader |
| `src/rpc_control.rs` | Background read-only JSON-RPC control plane (`getClusterNodes`, `getSlot`, `getSlotLeaders`, `getLatestBlockhash`), `ArcSwap` topology publishing, leader pre-warming |
| `src/filter.rs` | `TxAllowlistFilter` (`txv1` + legacy parser, `v0` ALT reject, IQLabs-only program check, `ed25519-dalek` verify, `post_chunk` metadata extractor) and `RecentSigDedup` |
| `src/relay.rs` | `RelayServer` HTTP/1.1 listener (`httparse`), `GET /health`, `POST /tpu/blast`, `ChunkStageStore` bounded atomic staging, `Ctrl+C` / `SIGTERM` graceful shutdown with tracked `JoinSet` in-flight connection drain, and `LocalMock` / `MainnetDryRun` / `MainnetLive` / loopback `SurfpoolRpc` backends |
| `src/bench.rs` | Local end-to-end 4 KB `txv1` QUIC benchmark and direct `sendmsg_x` vs POSIX `sendmsg` syscall comparison |
| `tests/relay_filter_and_http.rs` | Integration tests for program allowlist, `v0` ALT rejection, Ed25519 tamper rejection, dedup TTL, bounded disk staging, loopback Surfpool guard, HTTP error codes |
| `tests/safety_and_bench.rs` | Integration tests for `--confirm-mainnet-send` fail-closed gate, `msghdr_x` ABI layout, local QUIC benchmark verification |

---

## 7. Trade-Offs & Open Engineering Items (Rule #5)

Resolved pre-production hardening items:

1. **Cross-platform UDP portability (`src/macos_udp.rs`) [RESOLVED]:** Darwin `sendmsg_x` / `recvmsg_x`, `msghdr_x` ABI assertions, and macOS-only `setsockopt` flags are now gated behind `#[cfg(target_os = "macos")]` (keeping the Darwin fast path 100% intact). Non-macOS targets (`#[cfg(not(target_os = "macos"))]`) compile cleanly with zero Darwin symbols using a portable `StandardUdpSocket` fallback backed by `quinn`'s `TokioRuntime::wrap_udp_socket` (`quinn-udp` with Linux `sendmmsg` / GSO) and standard `UdpSocket` datagram I/O, unit-tested directly alongside the Darwin path.
2. **Graceful shutdown & bounded in-flight connection drain (`src/relay.rs`) [RESOLVED]:** `RelayServer` now tracks all active HTTP/1.1 connections in a `tokio::task::JoinSet`, handles `tokio::signal::ctrl_c()` (plus Unix `SIGTERM`) via `serve_until_shutdown`, closes the listener and idle keep-alive sockets immediately on shutdown, advertises `Connection: close` to active requests, and awaits in-flight request completion up to a bounded drain timeout (`DEFAULT_SHUTDOWN_DRAIN_TIMEOUT = 10s`, configurable via `shutdown_with_timeout`) before tearing down the QUIC pool.

Remaining open engineering caveats before deploying `sol-quic-jet` as a shared production sidecar:

3. **Linux host execution check:** The `StandardUdpSocket` fallback is compile-checked and unit-tested on macOS (`portable_standard_udp_fallback_roundtrips_and_implements_async_udp_socket`), and contains zero Darwin symbols, but full `cargo test --release` on an actual Linux runner (verifying `quinn-udp` `sendmmsg` / GSO throughput on the target kernel) should still be run in Linux CI before Linux production rollout.
4. **Contract v2 staging discriminator (`src/filter.rs`):** `extract_post_chunk_meta` currently matches only legacy `post_chunk(String)` (`[209, 8, 101, 123, 165, 205, 108, 54]`). Once Contract v2 `post_chunk_bytes(Vec<u8>)` (`[196, 202, 112, 144, 71, 254, 153, 200]`) is live, add its discriminator so binary chunks stage identically.
5. **Loopback binding behind `iq-gateway`:** `src/relay.rs` sets `Access-Control-Allow-Origin: *` and enforces per-process concurrency (`max_inflight_requests = 16`), not per-IP rate limiting. For public production deployment, keep `--bind 127.0.0.1:4899` behind `iq-gateway` (`IQ_TPU_RELAY_URL`) or a reverse proxy that terminates TLS and applies edge IP throttling.

---

## 8. Verified Build & Test Commands

```bash
cargo clippy --all-targets -- -D warnings
cargo test --release
./target/release/sol-quic-jet bench --count 5000 --endpoints 5 --validators 2 --concurrency 256
```
