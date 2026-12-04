use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Result;
use dmoe_common::crypto::KeyPair;
use dmoe_common::proto::dmoe::dataplane::v1::SparseLoCoEnvelope;
use dmoe_common::proto::dmoe::transparency::v1::SignedTreeHead;
use iroh::EndpointAddr;
use mesh_daemon::{MeshConfig, MeshNode};
use prost::Message;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .init();

    let runtime_base = std::env::var("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .or_else(|_| std::env::var("HOME").map(|h| PathBuf::from(h).join(".local/state")))
        .unwrap_or_else(|_| PathBuf::from("/var/run"))
        .join("dmoe-mesh");

    let uds_path = std::env::var("DMOE_MESH_UDS")
        .map(PathBuf::from)
        .unwrap_or_else(|_| runtime_base.join("mesh.sock"));
    let storage_dir = std::env::var("DMOE_MESH_STORAGE")
        .map(PathBuf::from)
        .unwrap_or_else(|_| runtime_base.join("dag"));
    let checkpoint_dir = std::env::var("DMOE_CHECKPOINT_DIR")
        .map(PathBuf::from)
        .ok();
    let bind_addr = match std::env::var("DMOE_BIND_ADDR") {
        Ok(raw) if !raw.trim().is_empty() => Some(raw.trim().parse()?),
        _ => None,
    };
    let enable_relay = std::env::var("DMOE_ENABLE_RELAY")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    let identity_seed = match std::env::var("DMOE_SEED_HEX") {
        Ok(hex_seed) if !hex_seed.is_empty() => {
            let bytes = hex::decode(hex_seed)?;
            bytes
                .try_into()
                .map_err(|_| anyhow::anyhow!("DMOE_SEED_HEX must be 32 bytes"))?
        }
        _ => KeyPair::generate().seed(),
    };

    let coordinator_pub_key = match std::env::var("DMOE_COORD_PUBKEY_HEX") {
        Ok(hex_pk) if !hex_pk.is_empty() => {
            let pk = hex::decode(hex_pk)?;
            if pk.len() != 32 {
                anyhow::bail!("DMOE_COORD_PUBKEY_HEX must be 32 bytes (64 hex chars)");
            }
            Some(pk)
        }
        _ => {
            if std::env::var("DMOE_ALLOW_UNPINNED_DEV").as_deref() != Ok("1") {
                anyhow::bail!(
                    "DMOE_COORD_PUBKEY_HEX is required to pin trusted STHs (set DMOE_ALLOW_UNPINNED_DEV=1 for local dev without STH verification)"
                );
            }
            None
        }
    };

    let node = Arc::new(
        MeshNode::start(MeshConfig {
            identity_seed,
            storage_dir,
            checkpoint_dir,
            uds_path: Some(uds_path.clone()),
            bind_addr,
            coordinator_pub_key,
            enable_relay,
        })
        .await?,
    );
    if std::env::var("DMOE_STH_ONLY")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
    {
        node.set_sth_only_mode(true);
    }

    let mut admin_bound = None::<String>;
    if let Ok(admin_addr) = std::env::var("DMOE_SIM_ADMIN_ADDR") {
        if !admin_addr.trim().is_empty() {
            let ln = TcpListener::bind(admin_addr.trim()).await?;
            admin_bound = Some(ln.local_addr()?.to_string());
            let node_ref = Arc::clone(&node);
            tokio::spawn(async move {
                while let Ok((stream, _)) = ln.accept().await {
                    let n = Arc::clone(&node_ref);
                    tokio::spawn(async move {
                        let (r, mut w) = stream.into_split();
                        let mut lines = BufReader::new(r).lines();
                        while let Ok(Some(line)) = lines.next_line().await {
                            let resp = handle_sim_admin_cmd(&n, &line).await;
                            let _ = w.write_all(format!("{resp}\n").as_bytes()).await;
                        }
                    });
                }
            });
        }
    }

    let ready = json!({
        "iroh_id": node.iroh_id_string(),
        "endpoint_addr": node.endpoint_addr(),
        "uds": uds_path.to_string_lossy(),
        "admin_addr": admin_bound,
    });
    println!("{ready}");

    tokio::signal::ctrl_c().await?;
    if let Ok(owned) = Arc::try_unwrap(node) {
        owned.shutdown().await?;
    }
    Ok(())
}

async fn handle_sim_admin_cmd(node: &MeshNode, line: &str) -> Value {
    let Ok(val) = serde_json::from_str::<Value>(line) else {
        return json!({"ok": false, "error": "invalid json"});
    };
    match val.get("cmd").and_then(|v| v.as_str()) {
        Some("info") => json!({
            "ok": true,
            "iroh_id": node.iroh_id_string(),
            "endpoint_addr": node.endpoint_addr(),
            "training_halted": node.gossip_sth().is_training_halted(),
            "sth_only_mode": node.gossip_sth().is_sth_only_mode(),
            "gossip_bytes_sent": node.gossip_sth().gossip_bytes_sent(),
            "gossip_bytes_recv": node.gossip_sth().gossip_bytes_recv(),
            "sth_bytes_sent": node.gossip_sth().sth_bytes_sent(),
            "sth_bytes_recv": node.gossip_sth().sth_bytes_recv(),
            "delta_bytes_sent": node.gossip_sth().delta_bytes_sent(),
            "delta_bytes_recv": node.gossip_sth().delta_bytes_recv(),
            "envelopes_sent": node.gossip_sth().envelopes_sent(),
            "envelopes_recv": node.gossip_sth().envelopes_recv(),
            "envelopes_deduped": node.gossip_sth().envelopes_deduped(),
            "pipeline_bytes_sent": node.pipeline_bus().bytes_sent(),
            "pipeline_bytes_recv": node.pipeline_bus().bytes_recv(),
            "pipeline_frames_sent": node.pipeline_bus().frames_sent(),
            "pipeline_frames_recv": node.pipeline_bus().frames_recv(),
        }),
        Some("set_sth_only_mode") => {
            let enabled = val.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
            node.set_sth_only_mode(enabled);
            json!({"ok": true, "sth_only_mode": enabled})
        }
        Some("set_delta_group_peers") => {
            let eg_id = val
                .get("expert_group_id")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as u32;
            let Some(addrs_val) = val.get("addrs") else {
                return json!({"ok": false, "error": "missing addrs"});
            };
            match serde_json::from_value::<Vec<EndpointAddr>>(addrs_val.clone()) {
                Ok(addrs) => {
                    let count = addrs.len();
                    node.set_delta_group_peers(eg_id, addrs).await;
                    json!({"ok": true, "expert_group_id": eg_id, "peers": count})
                }
                Err(e) => json!({"ok": false, "error": e.to_string()}),
            }
        }
        Some("gossip_envelope") => {
            let Some(env_hex) = val.get("envelope_hex").and_then(|v| v.as_str()) else {
                return json!({"ok": false, "error": "missing envelope_hex"});
            };
            let deliver_local = val
                .get("deliver_local")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let Ok(bytes) = hex::decode(env_hex) else {
                return json!({"ok": false, "error": "invalid hex"});
            };
            let Ok(env) = SparseLoCoEnvelope::decode(bytes.as_slice()) else {
                return json!({"ok": false, "error": "invalid SparseLoCoEnvelope protobuf"});
            };
            if deliver_local {
                node.gossip_sth().publish_local_delta(env.clone());
            }
            match node.gossip_sth().gossip_delta(env).await {
                Ok(peers_contacted) => json!({
                    "ok": true,
                    "peers_contacted": peers_contacted,
                }),
                Err(e) => json!({"ok": false, "error": e.to_string()}),
            }
        }
        Some("register_peer") => {
            let Some(addr_val) = val.get("addr") else {
                return json!({"ok": false, "error": "missing addr"});
            };
            match serde_json::from_value::<EndpointAddr>(addr_val.clone()) {
                Ok(addr) => {
                    node.register_peer(addr).await;
                    json!({"ok": true})
                }
                Err(e) => json!({"ok": false, "error": e.to_string()}),
            }
        }
        Some("register_pipeline_stage") => {
            let round_id = val.get("round_id").and_then(|v| v.as_u64()).unwrap_or(0);
            let pipeline_id = val.get("pipeline_id").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
            let stage_index = val.get("stage_index").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
            let Some(addr_val) = val.get("addr") else {
                return json!({"ok": false, "error": "missing addr"});
            };
            match serde_json::from_value::<EndpointAddr>(addr_val.clone()) {
                Ok(addr) => {
                    node.register_pipeline_stage(round_id, pipeline_id, stage_index, addr)
                        .await;
                    json!({"ok": true})
                }
                Err(e) => json!({"ok": false, "error": e.to_string()}),
            }
        }
        Some("observe_sth") => {
            let Some(sth_hex) = val.get("sth_hex").and_then(|v| v.as_str()) else {
                return json!({"ok": false, "error": "missing sth_hex"});
            };
            let Ok(bytes) = hex::decode(sth_hex) else {
                return json!({"ok": false, "error": "invalid hex"});
            };
            let Ok(sth) = SignedTreeHead::decode(bytes.as_slice()) else {
                return json!({"ok": false, "error": "invalid SignedTreeHead protobuf"});
            };
            match node.gossip_sth().observe_sth(sth).await {
                Ok(eq) => json!({
                    "ok": true,
                    "equivocation_detected": eq.is_some(),
                    "training_halted": node.gossip_sth().is_training_halted(),
                }),
                Err(e) => json!({"ok": false, "error": e.to_string()}),
            }
        }
        _ => json!({"ok": false, "error": "unknown cmd"}),
    }
}
