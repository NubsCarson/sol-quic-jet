use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use arc_swap::ArcSwap;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::watch;

use crate::quic::JetQuicPool;
use crate::txv1::{Hash, decode_bs58_32};

/// Official Solana mainnet-beta RPC endpoint (control-plane only, NEVER on the send hotpath).
pub const MAINNET_RPC_URL: &str = "https://api.mainnet-beta.solana.com/";

#[derive(Debug, Clone)]
pub struct ValidatorTpuContact {
    pub pubkey: String,
    pub tpu_quic: Option<SocketAddr>,
    pub tpu_forwards_quic: Option<SocketAddr>,
}

#[derive(Debug, Clone)]
pub struct UpcomingLeader {
    pub pubkey: String,
    pub start_slot: u64,
    pub slot_count: u64,
    pub tpu_quic: Option<SocketAddr>,
    pub tpu_forwards_quic: Option<SocketAddr>,
}

/// Immutable leader schedule + cluster TPU topology + blockhash snapshot
/// published to the wait-free `ArcSwap` for zero-lock reads by the send hotpath.
#[derive(Debug, Clone)]
pub struct ClusterTopologySnapshot {
    pub current_slot: u64,
    pub recent_blockhash: Hash,
    pub recent_blockhash_bs58: String,
    pub last_valid_block_height: u64,
    pub total_cluster_nodes: usize,
    pub nodes_with_tpu_quic: usize,
    pub upcoming_leaders: Vec<UpcomingLeader>,
    pub refreshed_at: Instant,
}

impl ClusterTopologySnapshot {
    /// Collect up to `fanout` unique target QUIC socket addresses for the current and upcoming
    /// leaders, coalescing validators sharing the same proxy/TPU address.
    pub fn target_addrs(&self, fanout: usize, prefer_forwards: bool) -> Vec<SocketAddr> {
        let mut out = Vec::with_capacity(fanout);
        let mut seen = HashSet::with_capacity(fanout * 2);

        for leader in &self.upcoming_leaders {
            let addr = if prefer_forwards {
                leader.tpu_forwards_quic.or(leader.tpu_quic)
            } else {
                leader.tpu_quic.or(leader.tpu_forwards_quic)
            };
            if let Some(a) = addr
                && seen.insert(a)
            {
                out.push(a);
                if out.len() >= fanout {
                    break;
                }
            }
        }
        out
    }
}

/// Read-only Solana JSON-RPC control-plane client.
/// ONLY used in `probe-mainnet` and the background control-plane loop, NEVER on the QUIC hotpath.
pub struct RpcControlClient {
    http: reqwest::Client,
    rpc_url: String,
}

#[derive(Debug, Deserialize)]
struct RpcResponse<T> {
    result: Option<T>,
    error: Option<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawClusterNode {
    pubkey: String,
    tpu_quic: Option<String>,
    tpu_forwards_quic: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawBlockhashResponse {
    value: RawBlockhashValue,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawBlockhashValue {
    blockhash: String,
    last_valid_block_height: u64,
}

impl RpcControlClient {
    pub fn new(rpc_url: impl Into<String>) -> Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .pool_idle_timeout(Duration::from_secs(30))
            .build()
            .context("build reqwest control-plane HTTP client")?;
        Ok(Self {
            http,
            rpc_url: rpc_url.into(),
        })
    }

    pub fn rpc_url(&self) -> &str {
        &self.rpc_url
    }

    async fn rpc_call<T: for<'de> Deserialize<'de>>(
        &self,
        method: &str,
        params: Value,
    ) -> Result<T> {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        let resp = self
            .http
            .post(&self.rpc_url)
            .json(&body)
            .send()
            .await
            .with_context(|| format!("HTTP POST {method} to {}", self.rpc_url))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            bail!("RPC {method} returned HTTP {status}: {text}");
        }
        let parsed: RpcResponse<T> = resp
            .json()
            .await
            .with_context(|| format!("decode JSON response for {method}"))?;
        if let Some(err) = parsed.error {
            bail!("RPC {method} error: {err}");
        }
        parsed
            .result
            .with_context(|| format!("RPC {method} returned null result"))
    }

    /// Fetch live cluster nodes and parse their `tpuQuic` and `tpuForwardsQuic` addresses.
    pub async fn fetch_cluster_nodes(&self) -> Result<HashMap<String, ValidatorTpuContact>> {
        let raw: Vec<RawClusterNode> = self.rpc_call("getClusterNodes", json!([])).await?;
        let mut map = HashMap::with_capacity(raw.len());
        for node in raw {
            let tpu_quic = node
                .tpu_quic
                .as_deref()
                .and_then(|s| s.parse::<SocketAddr>().ok());
            let tpu_forwards_quic = node
                .tpu_forwards_quic
                .as_deref()
                .and_then(|s| s.parse::<SocketAddr>().ok());
            map.insert(
                node.pubkey.clone(),
                ValidatorTpuContact {
                    pubkey: node.pubkey,
                    tpu_quic,
                    tpu_forwards_quic,
                },
            );
        }
        Ok(map)
    }

    /// Fetch current processed slot.
    pub async fn fetch_slot(&self) -> Result<u64> {
        self.rpc_call("getSlot", json!([{"commitment": "processed"}]))
            .await
    }

    /// Fetch upcoming slot leaders starting at `start_slot` for `limit` slots.
    pub async fn fetch_slot_leaders(&self, start_slot: u64, limit: u64) -> Result<Vec<String>> {
        self.rpc_call("getSlotLeaders", json!([start_slot, limit]))
            .await
    }

    /// Fetch latest confirmed blockhash for transaction construction.
    pub async fn fetch_latest_blockhash(&self) -> Result<(Hash, String, u64)> {
        let res: RawBlockhashResponse = self
            .rpc_call(
                "getLatestBlockhash",
                json!([{"commitment": "confirmed"}]),
            )
            .await?;
        let hash = decode_bs58_32(&res.value.blockhash)
            .with_context(|| format!("decode blockhash {}", res.value.blockhash))?;
        Ok((hash, res.value.blockhash, res.value.last_valid_block_height))
    }

    /// Build a complete cluster topology snapshot from cached or fresh cluster nodes.
    pub async fn refresh_snapshot(
        &self,
        cluster_nodes: &HashMap<String, ValidatorTpuContact>,
        lookahead_slots: u64,
    ) -> Result<ClusterTopologySnapshot> {
        let (slot_res, bh_res) =
            tokio::join!(self.fetch_slot(), self.fetch_latest_blockhash());
        let current_slot = slot_res?;
        let (recent_blockhash, recent_blockhash_bs58, last_valid_block_height) = bh_res?;
        let slot_leaders = self
            .fetch_slot_leaders(current_slot, lookahead_slots.max(4))
            .await?;

        let upcoming_leaders = group_upcoming_leaders(current_slot, &slot_leaders, cluster_nodes);
        let nodes_with_tpu_quic = cluster_nodes
            .values()
            .filter(|n| n.tpu_quic.is_some())
            .count();

        Ok(ClusterTopologySnapshot {
            current_slot,
            recent_blockhash,
            recent_blockhash_bs58,
            last_valid_block_height,
            total_cluster_nodes: cluster_nodes.len(),
            nodes_with_tpu_quic,
            upcoming_leaders,
            refreshed_at: Instant::now(),
        })
    }
}

fn group_upcoming_leaders(
    start_slot: u64,
    slot_leaders: &[String],
    cluster_nodes: &HashMap<String, ValidatorTpuContact>,
) -> Vec<UpcomingLeader> {
    let mut grouped: Vec<UpcomingLeader> = Vec::new();
    for (offset, pubkey) in slot_leaders.iter().enumerate() {
        let slot = start_slot + offset as u64;
        if let Some(last) = grouped.last_mut()
            && last.pubkey == *pubkey
        {
            last.slot_count += 1;
            continue;
        }
        let contact = cluster_nodes.get(pubkey);
        grouped.push(UpcomingLeader {
            pubkey: pubkey.clone(),
            start_slot: slot,
            slot_count: 1,
            tpu_quic: contact.and_then(|c| c.tpu_quic),
            tpu_forwards_quic: contact.and_then(|c| c.tpu_forwards_quic),
        });
    }
    grouped
}

#[derive(Debug, Clone, Copy)]
pub struct ControlPlaneConfig {
    pub lookahead_slots: u64,
    pub prewarm_fanout: usize,
    pub prefer_forwards: bool,
    pub endpoints_per_peer: usize,
}

/// Spawn the background control-plane loop that refreshes leader schedules + blockhashes
/// via RPC and pre-warms QUIC connections to upcoming leaders ahead of their slots.
/// Publishes snapshots into `ArcSwap` so the send hotpath stays 100% wait-free and RPC-free.
pub fn spawn_background_control_plane(
    rpc: Arc<RpcControlClient>,
    pool: Arc<JetQuicPool>,
    topology: Arc<ArcSwap<ClusterTopologySnapshot>>,
    mut cached_nodes: HashMap<String, ValidatorTpuContact>,
    cfg: ControlPlaneConfig,
    mut shutdown_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut last_nodes_refresh = Instant::now();
        let mut interval = tokio::time::interval(Duration::from_millis(1600));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = interval.tick() => {
                    if last_nodes_refresh.elapsed() >= Duration::from_secs(60)
                        && let Ok(fresh_nodes) = rpc.fetch_cluster_nodes().await
                    {
                        cached_nodes = fresh_nodes;
                        last_nodes_refresh = Instant::now();
                    }
                    if let Ok(snapshot) = rpc.refresh_snapshot(&cached_nodes, cfg.lookahead_slots).await {
                        let targets = snapshot.target_addrs(cfg.prewarm_fanout, cfg.prefer_forwards);
                        topology.store(Arc::new(snapshot));
                        pool.prune_closed().await;
                        let _ = pool.prewarm_peers(&targets, cfg.endpoints_per_peer).await;
                    }
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_leaders_and_coalesce_duplicate_proxy_addrs() {
        let mut nodes = HashMap::new();
        let shared: SocketAddr = "198.51.100.10:8009".parse().unwrap();
        let second: SocketAddr = "198.51.100.20:8009".parse().unwrap();
        nodes.insert(
            "LeaderA".to_string(),
            ValidatorTpuContact {
                pubkey: "LeaderA".to_string(),
                tpu_quic: Some(shared),
                tpu_forwards_quic: None,
            },
        );
        nodes.insert(
            "LeaderB".to_string(),
            ValidatorTpuContact {
                pubkey: "LeaderB".to_string(),
                tpu_quic: Some(shared),
                tpu_forwards_quic: None,
            },
        );
        nodes.insert(
            "LeaderC".to_string(),
            ValidatorTpuContact {
                pubkey: "LeaderC".to_string(),
                tpu_quic: Some(second),
                tpu_forwards_quic: None,
            },
        );

        let slots = vec![
            "LeaderA".to_string(),
            "LeaderA".to_string(),
            "LeaderB".to_string(),
            "LeaderC".to_string(),
        ];
        let grouped = group_upcoming_leaders(100, &slots, &nodes);
        assert_eq!(grouped.len(), 3);
        assert_eq!(grouped[0].start_slot, 100);
        assert_eq!(grouped[0].slot_count, 2);

        let snap = ClusterTopologySnapshot {
            current_slot: 100,
            recent_blockhash: [0u8; 32],
            recent_blockhash_bs58: "11111111111111111111111111111111".to_string(),
            last_valid_block_height: 200,
            total_cluster_nodes: 3,
            nodes_with_tpu_quic: 3,
            upcoming_leaders: grouped,
            refreshed_at: Instant::now(),
        };
        let addrs = snap.target_addrs(4, false);
        assert_eq!(addrs, vec![shared, second]);
    }
}
