# sol-quic-jet

macOS-native, syscall-minimized Rust Solana TPU QUIC sender designed for 4 KB (4,096-byte `txv1`) transactions, modeled after `rpcpool/yellowstone-jet`.

## Architecture

- **`src/macos_udp.rs`**: Custom `quinn::AsyncUdpSocket` backed by Darwin `sendmsg_x` / `recvmsg_x` batched UDP syscalls (`msghdr_x` ARM64 ABI verified with `offset_of!` unit tests), thread-local pre-allocated batch scratch buffers (up to 64 datagrams/syscall, zero heap allocations, zero locks), `tokio::io::unix::AsyncFd` (`kqueue`), `SO_SNDBUF`/`SO_RCVBUF` tuned to 8 MiB (`kern.ipc.maxsockbuf`), `SO_NOSIGPIPE`, `IP_DONTFRAG`, `SO_REUSEADDR`, and exact atomic syscall/datagram counters. Enables `quinn-udp/fast-apple-datapath` so `quinn` passes 32 receive slots into `poll_recv`.
- **`src/identity.rs`**: Random Ed25519 identity generator + byte-exact 249-byte Solana X.509 client certificate and 48-byte PKCS#8 private key matching `yellowstone-jet` / `solana-tls-utils`, X25519-only `ring` TLS 1.3 provider, ALPN `solana-tpu`, SNI `{ip}.{port}.sol`, and custom `SkipServerVerification`.
- **`src/quic.rs`**: Multi-endpoint / multi-identity QUIC pool (`JetQuicPool`) with `yellowstone-jet` `TransportConfig` (`send_fairness(false)`, 10s idle timeout, 1s keepalive, GSO enabled, MTUD via `IP_DONTFRAG`), wait-free `ArcSwap` warm-connection snapshots (zero locks, zero RPC, zero confirmation polling on the send hotpath), fire-and-forget unidirectional streams (`open_uni` -> zero-copy `write_chunk(Bytes)` -> `finish()`), plus `MockTpuValidator` for local benchmarking.
- **`src/txv1.rs`**: Zero-copy / single-allocation SIMD-0296/0385 `txv1` serializer (up to 4,096 bytes) verified byte-for-byte against `iqlabs-solana-sdk/src/sdk/writer/v1_tx.ts`, parallel `rayon` 4 KB batch signing, Ed25519 receiver verification (`ParsedTxV1::parse_and_verify`), and raw pre-signed tx loader.
- **`src/rpc_control.rs`**: Background control-plane client using `https://api.mainnet-beta.solana.com/` (never on the send hotpath) for `getClusterNodes`, `getSlot`, `getSlotLeaders`, and `getLatestBlockhash`, publishing immutable snapshots to `ArcSwap` and pre-warming upcoming leader QUIC connections ahead of their slots.

## Usage

```bash
# Build optimized release binary (opt-level=3, lto="thin", codegen-units=1)
cargo build --release

# Run full unit + integration test suite
cargo test --release

# Run local 4 KB txv1 QUIC + sendmsg_x/recvmsg_x benchmark (ZERO mainnet traffic)
./target/release/sol-quic-jet bench --count 5000 --endpoints 5 --validators 2 --concurrency 256

# Read-only mainnet topology + live QUIC TLS 1.3 pre-warm probe (ZERO txs sent)
./target/release/sol-quic-jet probe-mainnet --leaders 6 --endpoints 2

# Gated mainnet sender (refuses without explicit --confirm-mainnet-send)
./target/release/sol-quic-jet send-mainnet --confirm-mainnet-send --raw-tx-path ./txs/ --endpoints 5 --fanout 4
```
