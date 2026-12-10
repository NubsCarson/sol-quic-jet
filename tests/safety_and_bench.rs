use std::process::Command;

use sol_quic_jet::bench::{BenchConfig, run_local_benchmark};
use sol_quic_jet::txv1::MAX_TX_V1_SIZE;

/// Confirm `send-mainnet` refuses to run without explicit `--confirm-mainnet-send`.
#[test]
fn send_mainnet_refuses_without_confirm_flag() {
    let bin = env!("CARGO_BIN_EXE_sol-quic-jet");
    let output = Command::new(bin)
        .arg("send-mainnet")
        .output()
        .expect("spawn sol-quic-jet binary");

    assert!(
        !output.status.success(),
        "send-mainnet must fail without --confirm-mainnet-send"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("REFUSED") && stderr.contains("--confirm-mainnet-send"),
        "unexpected stderr: {stderr}"
    );
}

/// End-to-end integration test verifying >= 300 TPS on 4,096-byte txv1 over real
/// QUIC + TLS 1.3 + Darwin sendmsg_x/recvmsg_x with full signature validation.
#[tokio::test]
async fn local_4kb_quic_bench_exceeds_300_tps_and_batches_syscalls() {
    let report = run_local_benchmark(BenchConfig {
        count: 600,
        tx_size: MAX_TX_V1_SIZE,
        endpoints: 4,
        validators: 2,
        fanout: 1,
        concurrency: 128,
        verify_sigs: true,
        raw_syscall_datagrams: 4096,
    })
    .await
    .unwrap();

    assert_eq!(report.valid_deliveries, 600);
    assert_eq!(report.invalid_deliveries, 0);
    assert_eq!(report.total_bytes_received, 600 * MAX_TX_V1_SIZE as u64);
    assert!(
        report.unique_tps >= 300.0,
        "expected >= 300 TPS, got {:.1}",
        report.unique_tps
    );
    assert_eq!(report.raw_syscall.batch_sent, 4096);
    #[cfg(target_os = "macos")]
    assert!(
        report.sender_udp.datagrams_per_syscall() > 1.0,
        "expected sendmsg_x batching > 1.0 datagrams/syscall, got {:.2}",
        report.sender_udp.datagrams_per_syscall()
    );
    #[cfg(target_os = "macos")]
    assert!(
        report.raw_syscall.syscall_reduction >= 32.0,
        "expected >= 32x raw syscall reduction, got {:.2}x",
        report.raw_syscall.syscall_reduction
    );
}
