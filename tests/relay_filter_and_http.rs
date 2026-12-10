use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::Command;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};

use sol_quic_jet::filter::{
    COMPUTE_BUDGET_PROGRAM_ID_STR, DEFAULT_DEDUP_MAX_ENTRIES, DEFAULT_DEDUP_TTL,
    IQLABS_PROGRAM_ID_STR, POST_CHUNK_DISCRIMINATOR, write_short_u16,
};
use sol_quic_jet::relay::{
    RelayConfig, RelayModeConfig, RelayServer, StageConfig, encode_binary_bundle,
    validate_loopback_surfpool_url,
};
use sol_quic_jet::txv1::{
    AccountMeta, Instruction, MAX_TX_V1_SIZE, Pubkey, TxV1Config, build_v1_transaction,
    decode_bs58_32,
};

const SYSTEM_PROGRAM_STR: &str = "11111111111111111111111111111111";
const MEMO_PROGRAM_STR: &str = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr";

fn localhost_ephemeral() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

/// Construct a genuine Anchor `post_chunk` instruction matching
/// `@iqlabs-official/solana-sdk` (`idl/code_in.json`).
fn make_post_chunk_txv1(
    signer: &SigningKey,
    session_pda: Pubkey,
    recent_blockhash: [u8; 32],
    chunk_index: u32,
    chunk_payload: &str,
) -> Bytes {
    let user = signer.verifying_key().to_bytes();
    let mut data = Vec::with_capacity(8 + 4 + 4 + chunk_payload.len() + 2);
    data.extend_from_slice(&POST_CHUNK_DISCRIMINATOR);
    data.extend_from_slice(&chunk_index.to_le_bytes());
    data.extend_from_slice(&(chunk_payload.len() as u32).to_le_bytes());
    data.extend_from_slice(chunk_payload.as_bytes());
    data.push(0u8); // method
    data.push(0u8); // decode_break

    let ix = Instruction {
        program_id: decode_bs58_32(IQLABS_PROGRAM_ID_STR).unwrap(),
        accounts: vec![
            AccountMeta::new(user, true, true),
            AccountMeta::writable(session_pda),
        ],
        data,
    };
    build_v1_transaction(signer, &[ix], recent_blockhash, TxV1Config::default())
        .unwrap()
        .raw
}

/// Build an exact 4,096-byte real IQLabs `post_chunk` `txv1` transaction.
fn make_exact_4kb_post_chunk_txv1(
    signer: &SigningKey,
    session_pda: Pubkey,
    recent_blockhash: [u8; 32],
    chunk_index: u32,
) -> Bytes {
    let probe = make_post_chunk_txv1(signer, session_pda, recent_blockhash, chunk_index, "");
    let payload_len = MAX_TX_V1_SIZE - probe.len();
    let tag = format!("chunk:{chunk_index:06}:");
    let mut payload = String::with_capacity(payload_len);
    payload.push_str(&tag);
    while payload.len() < payload_len {
        payload.push('Q');
    }
    payload.truncate(payload_len);
    let raw = make_post_chunk_txv1(signer, session_pda, recent_blockhash, chunk_index, &payload);
    assert_eq!(raw.len(), MAX_TX_V1_SIZE);
    raw
}

fn make_single_ix_txv1(signer: &SigningKey, program_str: &str, data: Vec<u8>) -> Bytes {
    let user = signer.verifying_key().to_bytes();
    let ix = Instruction {
        program_id: decode_bs58_32(program_str).unwrap(),
        accounts: vec![AccountMeta::new(user, true, true)],
        data,
    };
    build_v1_transaction(signer, &[ix], [0x42; 32], TxV1Config::default())
        .unwrap()
        .raw
}

fn make_v0_alt_tx() -> Bytes {
    let mut raw = Vec::new();
    raw.push(1u8); // 1 signature
    raw.extend_from_slice(&[0x55; 64]); // signature
    raw.push(0x80); // v0 versioned message prefix
    raw.extend_from_slice(&[1, 0, 1]); // header
    raw.push(2); // 2 static keys
    raw.extend_from_slice(&[0x11; 32]);
    raw.extend_from_slice(&decode_bs58_32(IQLABS_PROGRAM_ID_STR).unwrap());
    raw.extend_from_slice(&[0x22; 32]); // blockhash
    raw.push(1); // 1 ix
    raw.extend_from_slice(&[1, 0, 0]);
    raw.push(0); // 0 lookup tables
    Bytes::from(raw)
}

fn make_legacy_iqlabs_tx(signer: &SigningKey) -> Bytes {
    let user = signer.verifying_key().to_bytes();
    let session = [0xab; 32];
    let iq_prog = decode_bs58_32(IQLABS_PROGRAM_ID_STR).unwrap();
    let cb_prog = decode_bs58_32(COMPUTE_BUDGET_PROGRAM_ID_STR).unwrap();

    let accounts = [user, session, iq_prog, cb_prog];
    let mut msg = Vec::new();
    msg.push(1u8); // num_required_signatures
    msg.push(0u8); // num_readonly_signed_accounts
    msg.push(2u8); // num_readonly_unsigned_accounts
    write_short_u16(&mut msg, accounts.len() as u16);
    for a in &accounts {
        msg.extend_from_slice(a);
    }
    msg.extend_from_slice(&[0x77; 32]); // recent blockhash
    write_short_u16(&mut msg, 2); // 2 instructions
    // ix 0: ComputeBudget
    msg.push(3u8);
    write_short_u16(&mut msg, 0);
    write_short_u16(&mut msg, 5);
    msg.extend_from_slice(&[2, 0x40, 0x0d, 0x03, 0x00]);
    // ix 1: IQLabs post_chunk
    let mut iq_data = Vec::new();
    iq_data.extend_from_slice(&POST_CHUNK_DISCRIMINATOR);
    iq_data.extend_from_slice(&0u32.to_le_bytes());
    iq_data.extend_from_slice(&12u32.to_le_bytes());
    iq_data.extend_from_slice(b"legacy-chunk");
    iq_data.push(0u8);
    iq_data.push(0u8);
    msg.push(2u8);
    write_short_u16(&mut msg, 2);
    msg.extend_from_slice(&[0, 1]);
    write_short_u16(&mut msg, iq_data.len() as u16);
    msg.extend_from_slice(&iq_data);

    let sig = signer.sign(&msg).to_bytes();
    let mut raw = Vec::with_capacity(1 + 64 + msg.len());
    raw.push(1u8);
    raw.extend_from_slice(&sig);
    raw.extend_from_slice(&msg);
    Bytes::from(raw)
}

#[test]
fn relay_cli_rejects_local_mock_with_confirm_mainnet_send() {
    let bin = env!("CARGO_BIN_EXE_sol-quic-jet");
    let output = Command::new(bin)
        .args(["relay", "--local-mock", "2", "--confirm-mainnet-send"])
        .output()
        .expect("spawn sol-quic-jet binary");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("mutually exclusive"),
        "unexpected stderr: {stderr}"
    );
}

#[tokio::test]
async fn relay_accepts_real_iqlabs_txv1_and_legacy_byte_exact_and_cors() {
    let mut cfg = RelayConfig::local_mock(localhost_ephemeral(), 2);
    cfg.endpoints = 2;
    cfg.fanout = 2;
    cfg.capture_mock_payloads = true;
    let server = RelayServer::start(cfg).await.unwrap();
    let base = format!("http://{}", server.bound_addr());
    let http = reqwest::Client::new();

    // 1. CORS OPTIONS preflight.
    let preflight = http
        .request(reqwest::Method::OPTIONS, format!("{base}/tpu/blast"))
        .header("Origin", "http://127.0.0.1:4898")
        .header("Access-Control-Request-Method", "POST")
        .send()
        .await
        .unwrap();
    assert_eq!(preflight.status().as_u16(), 204);
    assert_eq!(
        preflight
            .headers()
            .get("access-control-allow-origin")
            .unwrap(),
        "*"
    );

    // 2. GET /health initial state.
    let health_resp = http.get(format!("{base}/health")).send().await.unwrap();
    assert_eq!(health_resp.status().as_u16(), 200);
    assert_eq!(
        health_resp
            .headers()
            .get("access-control-allow-origin")
            .unwrap(),
        "*"
    );
    let health: Value = health_resp.json().await.unwrap();
    assert_eq!(health["ok"], true);
    assert_eq!(health["mode"], "local-mock");
    assert_eq!(health["leaders_warmed"], 2);
    assert_eq!(health["total_batches"], 0);
    assert_eq!(health["total_txs_blasted"], 0);
    assert_eq!(health["total_txs_rejected"], 0);
    assert_eq!(health["total_mock_received"], 0);
    assert_eq!(health["allowlist"][0], IQLABS_PROGRAM_ID_STR);
    assert_eq!(health["allowlist"][1], COMPUTE_BUDGET_PROGRAM_ID_STR);

    // 3. Real txv1 post_chunk over application/octet-stream -> byte-exact receipt on both leaders.
    let signer = SigningKey::from_bytes(&[0x31; 32]);
    let txv1_raw = make_exact_4kb_post_chunk_txv1(&signer, [0x99; 32], [0x12; 32], 42);
    let bundle = encode_binary_bundle(std::slice::from_ref(&txv1_raw)).unwrap();

    let blast_resp = http
        .post(format!("{base}/tpu/blast"))
        .header("Content-Type", "application/octet-stream")
        .body(bundle)
        .send()
        .await
        .unwrap();
    assert_eq!(blast_resp.status().as_u16(), 200);
    let blast_json: Value = blast_resp.json().await.unwrap();
    assert_eq!(blast_json["ok"], true);
    assert_eq!(blast_json["mode"], "local-mock");
    assert_eq!(blast_json["txs_blasted"], 1);
    assert_eq!(blast_json["streams_ok"], 2);
    assert_eq!(blast_json["streams_err"], 0);
    assert_eq!(blast_json["mock_leaders_received"], 2);
    assert!(blast_json["datagrams_sent"].as_u64().unwrap() > 0);
    assert!(blast_json["sendmsg_x_calls"].as_u64().unwrap() > 0);

    let captured = server.mock_received_raw_txs();
    assert_eq!(captured.len(), 2);
    for leader_txs in &captured {
        assert_eq!(leader_txs.len(), 1);
        assert_eq!(leader_txs[0], txv1_raw, "mock leader must receive byte-exact txv1");
    }

    // 4. Real legacy IQLabs + ComputeBudget tx over application/json base64 -> byte-exact receipt.
    let legacy_raw = make_legacy_iqlabs_tx(&signer);
    let json_body = json!({
        "txs": [BASE64_STANDARD.encode(&legacy_raw)]
    });
    let json_resp = http
        .post(format!("{base}/tpu/blast"))
        .header("Content-Type", "application/json; charset=utf-8")
        .json(&json_body)
        .send()
        .await
        .unwrap();
    assert_eq!(json_resp.status().as_u16(), 200);
    let json_val: Value = json_resp.json().await.unwrap();
    assert_eq!(json_val["ok"], true);
    assert_eq!(json_val["txs_blasted"], 1);
    assert_eq!(json_val["mock_leaders_received"], 2);

    let captured_after = server.mock_received_raw_txs();
    for leader_txs in &captured_after {
        assert_eq!(leader_txs.len(), 2);
        assert_eq!(
            leader_txs[1], legacy_raw,
            "mock leader must receive byte-exact legacy tx"
        );
    }

    server.shutdown().await;
}

#[tokio::test]
async fn relay_rejects_forged_v0_malformed_oversized_with_zero_packets_sent() {
    let mut cfg = RelayConfig::local_mock(localhost_ephemeral(), 2);
    cfg.endpoints = 2;
    cfg.fanout = 2;
    cfg.max_batch = 4;
    cfg.max_body_bytes = 16_384;
    let server = RelayServer::start(cfg).await.unwrap();
    let base = format!("http://{}", server.bound_addr());
    let http = reqwest::Client::new();

    // Let immediate post-handshake QUIC control ACKs / MTUD probes settle before
    // snapshotting UDP counters (keepalive interval is 1s).
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    let udp_before = server.udp_stats();
    let streams_before = server.stream_counters();
    let signer = SigningKey::from_bytes(&[0x44; 32]);
    let valid_iq = make_post_chunk_txv1(&signer, [0x22; 32], [0x33; 32], 0, "valid-chunk");

    // 1. Forged SystemProgram transfer -> 403 NonAllowlistedProgram
    let sys_tx = make_single_ix_txv1(
        &signer,
        SYSTEM_PROGRAM_STR,
        vec![2, 0, 0, 0, 100, 0, 0, 0, 0, 0, 0, 0],
    );
    let r = http
        .post(format!("{base}/tpu/blast"))
        .header("Content-Type", "application/octet-stream")
        .body(encode_binary_bundle(std::slice::from_ref(&sys_tx)).unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 403);
    assert_eq!(r.headers().get("access-control-allow-origin").unwrap(), "*");
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["ok"], false);
    assert_eq!(v["rejected_index"], 0);
    assert_eq!(v["reason"], "NonAllowlistedProgram");
    assert_eq!(v["program_id"], SYSTEM_PROGRAM_STR);

    // 2. Memo program -> 403 NonAllowlistedProgram
    let memo_tx = make_single_ix_txv1(&signer, MEMO_PROGRAM_STR, b"spam-memo".to_vec());
    let r = http
        .post(format!("{base}/tpu/blast"))
        .json(&json!({ "txs": [BASE64_STANDARD.encode(&memo_tx)] }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 403);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["reason"], "NonAllowlistedProgram");
    assert_eq!(v["program_id"], MEMO_PROGRAM_STR);

    // 3. Unknown random program -> 403 NonAllowlistedProgram
    let unknown_prog = bs58::encode([0xfe; 32]).into_string();
    let unknown_tx = make_single_ix_txv1(&signer, &unknown_prog, vec![1, 2, 3]);
    let r = http
        .post(format!("{base}/tpu/blast"))
        .json(&json!({ "txs": [BASE64_STANDARD.encode(&unknown_tx)] }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 403);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["reason"], "NonAllowlistedProgram");
    assert_eq!(v["program_id"], unknown_prog);

    // 4. Atomic batch rejection: valid IQLabs at index 0 + forged SystemProgram at index 1 -> 403 & 0 sent!
    let r = http
        .post(format!("{base}/tpu/blast"))
        .header("Content-Type", "application/octet-stream")
        .body(encode_binary_bundle(&[valid_iq.clone(), sys_tx]).unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 403);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["ok"], false);
    assert_eq!(v["rejected_index"], 1);
    assert_eq!(v["reason"], "NonAllowlistedProgram");
    assert_eq!(v["program_id"], SYSTEM_PROGRAM_STR);

    // 5. Pure ComputeBudget tx (no IQLabs ix) -> 403 NoIqlabsInstruction
    let cb_only_tx = make_single_ix_txv1(
        &signer,
        COMPUTE_BUDGET_PROGRAM_ID_STR,
        vec![2, 0x40, 0x0d, 0x03, 0x00],
    );
    let r = http
        .post(format!("{base}/tpu/blast"))
        .header("Content-Type", "application/octet-stream")
        .body(encode_binary_bundle(&[cb_only_tx]).unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 403);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["reason"], "NoIqlabsInstruction");

    // 6. v0 ALT transaction -> 403 V0AltUnsupported
    let v0_tx = make_v0_alt_tx();
    let r = http
        .post(format!("{base}/tpu/blast"))
        .header("Content-Type", "application/octet-stream")
        .body(encode_binary_bundle(&[v0_tx]).unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 403);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["reason"], "V0AltUnsupported");

    // 7. Malformed bytes -> 400 MalformedTransaction
    let garbage = Bytes::from_static(&[0x81, 0x01, 0x00, 0x01, 0xff]);
    let r = http
        .post(format!("{base}/tpu/blast"))
        .header("Content-Type", "application/octet-stream")
        .body(encode_binary_bundle(&[garbage]).unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 400);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["reason"], "MalformedTransaction");

    // 8. Oversized single tx (> 4096 B) -> 413 OversizedTransaction
    let oversized_tx = vec![0x81u8; MAX_TX_V1_SIZE + 1];
    let r = http
        .post(format!("{base}/tpu/blast"))
        .json(&json!({ "txs": [BASE64_STANDARD.encode(&oversized_tx)] }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 413);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["reason"], "OversizedTransaction");

    // 9. Batch size cap (> max_batch = 4) -> 400 BatchTooLarge
    let five_txs = vec![
        valid_iq.clone(),
        valid_iq.clone(),
        valid_iq.clone(),
        valid_iq.clone(),
        valid_iq,
    ];
    let r = http
        .post(format!("{base}/tpu/blast"))
        .header("Content-Type", "application/octet-stream")
        .body(encode_binary_bundle(&five_txs).unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 400);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["reason"], "BatchTooLarge");

    // 10. HTTP body size cap (> max_body_bytes = 16_384) -> 413 PayloadTooLarge
    let huge_body = vec![0u8; 20_000];
    let r = http
        .post(format!("{base}/tpu/blast"))
        .header("Content-Type", "application/octet-stream")
        .body(huge_body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 413);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["reason"], "PayloadTooLarge");

    // CRITICAL SECURITY INVARIANT: ZERO QUIC streams, ZERO UDP datagrams, ZERO mock receipts!
    assert_eq!(
        server.stream_counters(),
        streams_before,
        "rejected batches must open ZERO QUIC streams"
    );
    assert_eq!(
        server.mock_total_streams_and_bytes(),
        (0, 0),
        "mock leaders must receive ZERO streams and ZERO bytes on rejected batches"
    );
    let udp_after = server.udp_stats();
    assert_eq!(
        udp_after.datagrams_sent, udp_before.datagrams_sent,
        "rejected batches must send ZERO datagrams"
    );
    assert_eq!(
        udp_after.sendmsg_x_calls, udp_before.sendmsg_x_calls,
        "rejected batches must perform ZERO sendmsg_x syscalls"
    );
    let health: Value = http
        .get(format!("{base}/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["total_txs_blasted"], 0);
    assert_eq!(health["total_mock_received"], 0);
    assert!(health["total_txs_rejected"].as_u64().unwrap() >= 8);

    server.shutdown().await;
}

#[tokio::test]
async fn relay_e2e_350x4kb_binary_bundle_blast_high_tps_and_100pct_receipt() {
    let mut cfg = RelayConfig::local_mock(localhost_ephemeral(), 4);
    cfg.endpoints = 8;
    cfg.fanout = 4;
    cfg.concurrency = 256;
    cfg.max_batch = 512;
    cfg.max_body_bytes = 4_194_304;
    let server = RelayServer::start(cfg).await.unwrap();
    let base = format!("http://{}", server.bound_addr());
    let http = reqwest::Client::new();

    let signer = SigningKey::from_bytes(&[0x7a; 32]);
    let session = [0x8b; 32];
    let bh = [0x9c; 32];
    let count = 350usize;
    let txs: Vec<Bytes> = (0..count)
        .map(|i| make_exact_4kb_post_chunk_txv1(&signer, session, bh, i as u32))
        .collect();
    let bundle = encode_binary_bundle(&txs).unwrap();
    assert_eq!(bundle.len(), count * (2 + MAX_TX_V1_SIZE));

    let resp = http
        .post(format!("{base}/tpu/blast"))
        .header("Content-Type", "application/octet-stream")
        .body(bundle)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let body: Value = resp.json().await.unwrap();

    assert_eq!(body["ok"], true);
    assert_eq!(body["mode"], "local-mock");
    assert_eq!(body["txs_blasted"], 350);
    assert_eq!(body["streams_ok"], 1400);
    assert_eq!(body["streams_err"], 0);
    assert_eq!(body["mock_leaders_received"], 1400);

    let dispatch_tps = body["dispatch_tps"].as_f64().unwrap();
    let stream_tps = body["stream_tps"].as_f64().unwrap();
    let dgrams_per_syscall = body["datagrams_per_syscall"].as_f64().unwrap();
    let elapsed_ms = body["elapsed_ms"].as_f64().unwrap();

    assert!(
        dispatch_tps >= 300.0,
        "expected high dispatch TPS >= 300, got {dispatch_tps:.1} (elapsed_ms={elapsed_ms:.2})"
    );
    assert!(
        stream_tps >= 1200.0,
        "expected high stream TPS >= 1200, got {stream_tps:.1}"
    );
    assert!(body["datagrams_sent"].as_u64().unwrap() >= 1400);
    #[cfg(target_os = "macos")]
    assert!(
        dgrams_per_syscall > 1.0,
        "expected Darwin sendmsg_x batching > 1.0 datagrams/syscall, got {dgrams_per_syscall:.2}"
    );

    let health: Value = http
        .get(format!("{base}/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["total_batches"], 1);
    assert_eq!(health["total_txs_blasted"], 350);
    assert_eq!(health["total_mock_received"], 1400);
    assert_eq!(health["leaders_warmed"], 4);

    eprintln!(
        "E2E 350x4KB HTTP->QUIC relay: elapsed={elapsed_ms:.2}ms, dispatch_tps={dispatch_tps:.1}, stream_tps={stream_tps:.1}, dgrams_sent={}, sendmsg_x_calls={}, dgrams/syscall={dgrams_per_syscall:.2}, mock_received=1400/1400",
        body["datagrams_sent"], body["sendmsg_x_calls"]
    );

    server.shutdown().await;
}

#[tokio::test]
async fn relay_returns_429_when_inflight_semaphore_saturated() {
    let server = RelayServer::start(RelayConfig {
        bind: localhost_ephemeral(),
        mode: RelayModeConfig::LocalMock { validators: 4 },
        endpoints: 4,
        fanout: 4,
        concurrency: 64,
        max_batch: 512,
        max_body_bytes: 4_194_304,
        max_inflight_requests: 1,
        capture_mock_payloads: false,
        stage: None,
        dedup_ttl: Duration::ZERO,
        dedup_max_entries: DEFAULT_DEDUP_MAX_ENTRIES,
    })
    .await
    .unwrap();
    let base = format!("http://{}", server.bound_addr());
    let http = reqwest::Client::new();

    let signer = SigningKey::from_bytes(&[0x5c; 32]);
    let txs: Vec<Bytes> = (0..120)
        .map(|i| make_exact_4kb_post_chunk_txv1(&signer, [0x11; 32], [0x22; 32], i as u32))
        .collect();
    let bundle = Bytes::from(encode_binary_bundle(&txs).unwrap());

    // Fire 8 concurrent blasts against max_inflight_requests = 1 so at least one hits 429.
    let mut handles = Vec::new();
    for _ in 0..8 {
        let client = http.clone();
        let url = format!("{base}/tpu/blast");
        let payload = bundle.clone();
        handles.push(tokio::spawn(async move {
            client
                .post(url)
                .header("Content-Type", "application/octet-stream")
                .body(payload)
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        }));
    }

    let mut ok_count = 0usize;
    let mut rate_limited = 0usize;
    for h in handles {
        match h.await.unwrap() {
            200 => ok_count += 1,
            429 => rate_limited += 1,
            other => panic!("unexpected HTTP status {other}"),
        }
    }
    assert!(ok_count >= 1, "at least one blast should succeed");
    assert!(
        rate_limited >= 1,
        "expected at least one HTTP 429 when max_inflight_requests=1 is saturated (ok={ok_count})"
    );

    server.shutdown().await;
}

#[tokio::test]
async fn relay_mainnet_dry_run_warms_leaders_and_never_sends_txs() {
    use sol_quic_jet::quic::MockTpuValidator;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // Local mock QUIC leader advertised by a local mock Solana JSON-RPC endpoint.
    let mock_leader = MockTpuValidator::start(true).unwrap();
    let leader_tpu = mock_leader.addr().to_string();
    let leader_pubkey = "MockLeader111111111111111111111111111111111";

    let rpc_listener = TcpListener::bind(localhost_ephemeral()).await.unwrap();
    let rpc_addr = rpc_listener.local_addr().unwrap();

    let rpc_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = rpc_listener.accept().await {
            let tpu = leader_tpu.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                loop {
                    let n = match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let resp_json = if req.contains("getClusterNodes") {
                        json!({
                            "jsonrpc": "2.0",
                            "id": 1,
                            "result": [{
                                "pubkey": leader_pubkey,
                                "tpuQuic": tpu,
                                "tpuForwardsQuic": tpu
                            }]
                        })
                    } else if req.contains("getSlotLeaders") {
                        json!({
                            "jsonrpc": "2.0",
                            "id": 1,
                            "result": [leader_pubkey, leader_pubkey, leader_pubkey, leader_pubkey]
                        })
                    } else if req.contains("getSlot") {
                        json!({ "jsonrpc": "2.0", "id": 1, "result": 123456 })
                    } else {
                        json!({
                            "jsonrpc": "2.0",
                            "id": 1,
                            "result": {
                                "context": { "slot": 123456 },
                                "value": {
                                    "blockhash": "11111111111111111111111111111111",
                                    "lastValidBlockHeight": 200000
                                }
                            }
                        })
                    };
                    let body = resp_json.to_string();
                    let raw_http = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    if sock.write_all(raw_http.as_bytes()).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    // confirm_mainnet_send = false -> MUST enter mainnet-dry-run and send ZERO txs!
    let server = RelayServer::start(RelayConfig {
        bind: localhost_ephemeral(),
        mode: RelayModeConfig::Mainnet {
            rpc_url: format!("http://{rpc_addr}/"),
            confirm_mainnet_send: false,
            lookahead_slots: 4,
            prefer_forwards: false,
        },
        endpoints: 2,
        fanout: 1,
        concurrency: 32,
        max_batch: 64,
        max_body_bytes: 1_048_576,
        max_inflight_requests: 8,
        capture_mock_payloads: false,
        stage: None,
        dedup_ttl: DEFAULT_DEDUP_TTL,
        dedup_max_entries: DEFAULT_DEDUP_MAX_ENTRIES,
    })
    .await
    .unwrap();

    let base = format!("http://{}", server.bound_addr());
    let http = reqwest::Client::new();

    let health: Value = http
        .get(format!("{base}/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["mode"], "mainnet-dry-run");
    assert_eq!(health["leaders_warmed"], 1);

    let signer = SigningKey::from_bytes(&[0x66; 32]);
    // Forged tx is still rejected with 403 in dry-run mode.
    let sys_tx = make_single_ix_txv1(&signer, SYSTEM_PROGRAM_STR, vec![2, 0, 0, 0]);
    let bad = http
        .post(format!("{base}/tpu/blast"))
        .header("Content-Type", "application/octet-stream")
        .body(encode_binary_bundle(&[sys_tx]).unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status().as_u16(), 403);

    // Valid IQLabs tx returns 200 dry-run with ZERO streams/datagrams dispatched.
    let valid_tx = make_exact_4kb_post_chunk_txv1(&signer, [0x22; 32], [0x33; 32], 1);
    let ok = http
        .post(format!("{base}/tpu/blast"))
        .header("Content-Type", "application/octet-stream")
        .body(encode_binary_bundle(&[valid_tx]).unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status().as_u16(), 200);
    let body: Value = ok.json().await.unwrap();
    assert_eq!(body["ok"], true);
    assert_eq!(body["mode"], "mainnet-dry-run");
    assert_eq!(body["txs_blasted"], 0);
    assert_eq!(body["streams_ok"], 0);
    assert_eq!(body["datagrams_sent"], 0);
    assert_eq!(server.stream_counters(), (0, 0, 0));
    assert_eq!(mock_leader.stats().streams_received, 0);
    assert_eq!(mock_leader.stats().bytes_received, 0);

    server.shutdown().await;
    mock_leader.shutdown();
    rpc_task.abort();
}

#[test]
fn surfpool_rpc_strictly_refuses_non_loopback_urls() {
    for bad in [
        "https://api.mainnet-beta.solana.com",
        "http://api.mainnet-beta.solana.com:8899",
        "http://192.168.1.50:8899",
        "http://10.0.0.5:8899",
        "http://0.0.0.0:8899",
        "http://localhost.evil.com:8899",
        "https://127.0.0.1:18899",
        "http://user:pass@127.0.0.1:18899",
    ] {
        assert!(
            validate_loopback_surfpool_url(bad).is_err(),
            "non-loopback or unsafe URL must be refused: {bad}"
        );
    }

    for good in [
        "http://127.0.0.1:18899",
        "http://localhost:18899",
        "http://[::1]:18899",
    ] {
        assert!(
            validate_loopback_surfpool_url(good).is_ok(),
            "loopback URL should be accepted: {good}"
        );
    }

    let bin = env!("CARGO_BIN_EXE_sol-quic-jet");
    let output = Command::new(bin)
        .args(["relay", "--surfpool-rpc", "https://api.mainnet-beta.solana.com"])
        .output()
        .expect("spawn sol-quic-jet binary");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("REFUSED"),
        "expected REFUSED error for non-loopback --surfpool-rpc, got: {stderr}"
    );
}

#[tokio::test]
async fn relay_ed25519_reject_403_dedup_ttl_and_bounded_stage_dir() {
    let stage_root = std::env::temp_dir().join(format!(
        "sol_quic_jet_stage_test_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let mut cfg = RelayConfig::local_mock(localhost_ephemeral(), 2);
    cfg.endpoints = 2;
    cfg.fanout = 2;
    cfg.dedup_ttl = Duration::from_millis(180);
    cfg.stage = Some(StageConfig {
        dir: stage_root.clone(),
        max_files: 2,
        max_bytes: 32 * 1024,
    });
    let server = RelayServer::start(cfg).await.unwrap();
    let base = format!("http://{}", server.bound_addr());
    let http = reqwest::Client::new();

    let signer = SigningKey::from_bytes(&[0x91; 32]);
    let session = [0x82; 32];
    let session_b58 = bs58::encode(session).into_string();
    let tx0 = make_post_chunk_txv1(&signer, session, [0x11; 32], 0, "chunk-zero-data");
    let tx1 = make_post_chunk_txv1(&signer, session, [0x11; 32], 1, "chunk-one-data");
    let tx2 = make_post_chunk_txv1(&signer, session, [0x11; 32], 2, "chunk-two-over-quota");

    // 1. Tampered Ed25519 signature -> HTTP 403 InvalidSignature, 0 sent, 0 staged.
    let mut bad_sig = tx0.to_vec();
    let last = bad_sig.len() - 1;
    bad_sig[last] ^= 0x42;
    let r = http
        .post(format!("{base}/tpu/blast"))
        .header("Content-Type", "application/octet-stream")
        .body(encode_binary_bundle(&[Bytes::from(bad_sig)]).unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 403);
    let err_body: Value = r.json().await.unwrap();
    assert_eq!(err_body["reason"], "InvalidSignature");
    assert_eq!(server.mock_total_streams_and_bytes(), (0, 0));
    assert!(!stage_root.join(&session_b58).join("0.tx").exists());

    // 2. Valid tx0 -> 200 OK, staged byte-exact to <stage-dir>/<session>/0.tx.
    let r = http
        .post(format!("{base}/tpu/blast"))
        .header("Content-Type", "application/octet-stream")
        .body(encode_binary_bundle(std::slice::from_ref(&tx0)).unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let body: Value = r.json().await.unwrap();
    assert_eq!(body["txs_blasted"], 1);
    assert_eq!(body["txs_deduped"], 0);
    assert_eq!(body["txs_staged"], 1);
    assert_eq!(
        std::fs::read(stage_root.join(&session_b58).join("0.tx")).unwrap(),
        tx0.as_ref()
    );

    // 3. Immediate duplicate of tx0 -> skipped cleanly by recent-signature dedup.
    let r_dup = http
        .post(format!("{base}/tpu/blast"))
        .header("Content-Type", "application/octet-stream")
        .body(encode_binary_bundle(std::slice::from_ref(&tx0)).unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(r_dup.status().as_u16(), 200);
    let dup_body: Value = r_dup.json().await.unwrap();
    assert_eq!(dup_body["txs_blasted"], 0);
    assert_eq!(dup_body["txs_deduped"], 1);
    assert_eq!(dup_body["txs_staged"], 0);

    // 4. Pass-2 retry after dedup TTL expires -> accepted and blasted cleanly!
    tokio::time::sleep(Duration::from_millis(220)).await;
    let r_retry = http
        .post(format!("{base}/tpu/blast"))
        .header("Content-Type", "application/octet-stream")
        .body(encode_binary_bundle(std::slice::from_ref(&tx0)).unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(r_retry.status().as_u16(), 200);
    let retry_body: Value = r_retry.json().await.unwrap();
    assert_eq!(retry_body["txs_blasted"], 1);
    assert_eq!(retry_body["txs_deduped"], 0);

    // 5. Bounded disk quota (max_files = 2): tx1 stages (2/2), tx2 blasts but is NOT staged!
    let r2 = http
        .post(format!("{base}/tpu/blast"))
        .header("Content-Type", "application/octet-stream")
        .body(encode_binary_bundle(&[tx1.clone(), tx2]).unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status().as_u16(), 200);
    let b2: Value = r2.json().await.unwrap();
    assert_eq!(b2["txs_blasted"], 2);
    assert_eq!(b2["txs_staged"], 1);
    assert_eq!(
        std::fs::read(stage_root.join(&session_b58).join("1.tx")).unwrap(),
        tx1.as_ref()
    );
    assert!(!stage_root.join(&session_b58).join("2.tx").exists());

    let health: Value = http
        .get(format!("{base}/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["stage_enabled"], true);
    assert_eq!(health["staged_files"], 2);
    assert_eq!(health["total_stage_quota_drops"], 1);

    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&stage_root);
}

#[tokio::test]
async fn relay_surfpool_rpc_mode_forwards_and_stages_verified_txs() {
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let stage_root = std::env::temp_dir().join(format!(
        "sol_quic_jet_surfpool_test_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));

    let received_b64: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let recv_clone = received_b64.clone();
    let rpc_listener = TcpListener::bind(localhost_ephemeral()).await.unwrap();
    let rpc_addr = rpc_listener.local_addr().unwrap();

    let rpc_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = rpc_listener.accept().await {
            let store = recv_clone.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                let n = match sock.read(&mut buf).await {
                    Ok(n) if n > 0 => n,
                    _ => return,
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                if let Some(body_idx) = req.find("\r\n\r\n") {
                    let body_str = &req[body_idx + 4..];
                    if let Ok(v) = serde_json::from_str::<Value>(body_str)
                        && let Some(b64) = v["params"][0].as_str()
                    {
                        store.lock().unwrap().push(b64.to_string());
                    }
                }
                let resp_body = json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": "5FakeSig11111111111111111111111111111111111111111111111111111111111111111111111111111111"
                })
                .to_string();
                let raw = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = sock.write_all(raw.as_bytes()).await;
            });
        }
    });

    let mut cfg = RelayConfig::surfpool_rpc(localhost_ephemeral(), format!("http://{rpc_addr}"));
    cfg.stage = Some(StageConfig::new(stage_root.clone()));
    let server = RelayServer::start(cfg).await.unwrap();
    let base = format!("http://{}", server.bound_addr());
    let http = reqwest::Client::new();

    let signer = SigningKey::from_bytes(&[0xa3; 32]);
    let legacy_tx = make_legacy_iqlabs_tx(&signer);
    let session_b58 = bs58::encode([0xab; 32]).into_string();

    let resp = http
        .post(format!("{base}/tpu/blast"))
        .header("Content-Type", "application/octet-stream")
        .body(encode_binary_bundle(std::slice::from_ref(&legacy_tx)).unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let val: Value = resp.json().await.unwrap();
    assert_eq!(val["mode"], "surfpool-rpc");
    assert_eq!(val["txs_blasted"], 1);
    assert_eq!(val["txs_staged"], 1);
    assert_eq!(val["streams_ok"], 1);
    assert_eq!(val["streams_err"], 0);

    let forwarded = received_b64.lock().unwrap().clone();
    assert_eq!(forwarded.len(), 1);
    assert_eq!(BASE64_STANDARD.decode(&forwarded[0]).unwrap(), legacy_tx.as_ref());
    assert_eq!(
        std::fs::read(stage_root.join(&session_b58).join("0.tx")).unwrap(),
        legacy_tx.as_ref()
    );

    server.shutdown().await;
    rpc_task.abort();
    let _ = std::fs::remove_dir_all(&stage_root);
}

#[tokio::test]
async fn relay_graceful_shutdown_drains_inflight_request_and_closes_idle_keepalive() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let mut cfg = RelayConfig::local_mock(localhost_ephemeral(), 2);
    cfg.endpoints = 2;
    cfg.fanout = 2;
    let server = RelayServer::start(cfg).await.unwrap();
    let addr = server.bound_addr();

    // 1. Open an idle HTTP/1.1 keep-alive connection (GET /health, then leave socket open).
    let mut idle_conn = TcpStream::connect(addr).await.unwrap();
    idle_conn
        .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n")
        .await
        .unwrap();
    let mut idle_resp = vec![0u8; 4096];
    let n = idle_conn.read(&mut idle_resp).await.unwrap();
    assert!(String::from_utf8_lossy(&idle_resp[..n]).starts_with("HTTP/1.1 200 OK"));

    // 2. Open an in-flight POST /tpu/blast connection: send headers now, hold body briefly.
    let signer = SigningKey::from_bytes(&[0xb4; 32]);
    let tx_raw = make_exact_4kb_post_chunk_txv1(&signer, [0x44; 32], [0x55; 32], 7);
    let body = encode_binary_bundle(std::slice::from_ref(&tx_raw)).unwrap();
    let mut inflight_conn = TcpStream::connect(addr).await.unwrap();
    let headers = format!(
        "POST /tpu/blast HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
        body.len()
    );
    inflight_conn.write_all(headers.as_bytes()).await.unwrap();
    inflight_conn.flush().await.unwrap();

    // Let accept loop register the in-flight request header before signaling shutdown.
    tokio::time::sleep(Duration::from_millis(40)).await;

    // 3. Initiate graceful shutdown with bounded 3s drain in background.
    let shutdown_task =
        tokio::spawn(async move { server.shutdown_with_timeout(Duration::from_secs(3)).await });

    // Idle keep-alive connection must close promptly once shutdown starts.
    let mut eof_buf = [0u8; 64];
    let idle_eof = tokio::time::timeout(Duration::from_millis(500), idle_conn.read(&mut eof_buf))
        .await
        .expect("idle keep-alive connection must close during shutdown")
        .unwrap();
    assert_eq!(idle_eof, 0, "expected clean EOF on idle keep-alive socket");

    // Listener must stop accepting new connections during drain.
    assert!(
        TcpStream::connect(addr).await.is_err(),
        "listener should be closed once graceful shutdown begins"
    );

    // 4. Finish sending the in-flight request body; server must drain and return 200 + Connection: close.
    inflight_conn.write_all(&body).await.unwrap();
    inflight_conn.flush().await.unwrap();

    let mut resp_bytes = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(2),
        inflight_conn.read_to_end(&mut resp_bytes),
    )
    .await
    .expect("in-flight blast must complete during drain")
    .unwrap();
    let resp_str = String::from_utf8_lossy(&resp_bytes);
    assert!(
        resp_str.starts_with("HTTP/1.1 200 OK\r\n"),
        "expected HTTP 200 from drained in-flight request, got: {resp_str}"
    );
    assert!(
        resp_str.to_ascii_lowercase().contains("connection: close"),
        "drained response should advertise Connection: close, got: {resp_str}"
    );
    let body_idx = resp_str.find("\r\n\r\n").unwrap() + 4;
    let resp_json: Value = serde_json::from_str(&resp_str[body_idx..]).unwrap();
    assert_eq!(resp_json["ok"], true);
    assert_eq!(resp_json["txs_blasted"], 1);
    assert_eq!(resp_json["mock_leaders_received"], 2);

    let report = shutdown_task.await.unwrap();
    assert!(!report.timed_out, "drain should complete cleanly: {report:?}");
    assert_eq!(report.aborted_connections, 0);
    assert!(report.drained_connections >= 1);
}

#[tokio::test]
async fn relay_shutdown_enforces_bounded_drain_timeout_on_stalled_client() {
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpStream;

    let mut cfg = RelayConfig::local_mock(localhost_ephemeral(), 1);
    cfg.endpoints = 1;
    cfg.fanout = 1;
    let server = RelayServer::start(cfg).await.unwrap();
    let addr = server.bound_addr();

    // Open a connection and send headers promising a 100-byte body, then stall indefinitely.
    let mut stalled = TcpStream::connect(addr).await.unwrap();
    stalled
        .write_all(
            b"POST /tpu/blast HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/octet-stream\r\nContent-Length: 100\r\n\r\n",
        )
        .await
        .unwrap();
    stalled.flush().await.unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;

    let start = std::time::Instant::now();
    let report = server.shutdown_with_timeout(Duration::from_millis(120)).await;
    let elapsed = start.elapsed();

    assert!(report.timed_out, "expected bounded drain timeout: {report:?}");
    assert_eq!(report.aborted_connections, 1);
    assert!(
        elapsed < Duration::from_secs(2),
        "bounded drain took too long: {elapsed:?}"
    );
    drop(stalled);
}
