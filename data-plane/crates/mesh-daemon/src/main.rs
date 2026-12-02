use std::path::PathBuf;

use anyhow::Result;
use dmoe_common::crypto::KeyPair;
use mesh_daemon::{MeshConfig, MeshNode};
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

    let node = MeshNode::start(MeshConfig {
        identity_seed,
        storage_dir,
        checkpoint_dir,
        uds_path: Some(uds_path.clone()),
        bind_addr: None,
        coordinator_pub_key,
        enable_relay,
    })
    .await?;

    println!(
        "dmoe-mesh-daemon ready: iroh_id={} uds={}",
        node.iroh_id_string(),
        uds_path.display()
    );

    tokio::signal::ctrl_c().await?;
    node.shutdown().await?;
    Ok(())
}
