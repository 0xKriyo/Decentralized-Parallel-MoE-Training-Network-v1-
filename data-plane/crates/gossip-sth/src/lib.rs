//! Pairwise Factored Gossip over Iroh QUIC for `SparseLoCoEnvelope` payloads with
//! piggybacked coordinator `SignedTreeHead`s, local RFC 6962 consistency verification,
//! and automatic signed `EquivocationProof` mesh alerts that halt honest nodes.

pub mod merkle;

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Result};
use dmoe_common::crypto::{verify_domain, KeyPair, DOMAIN_SPARSELOCO_ENVELOPE};
use dmoe_common::proto::dmoe::dataplane::v1::SparseLoCoEnvelope;
use dmoe_common::proto::dmoe::transparency::v1::{
    ConsistencyProof, EquivocationProof, SignedTreeHead,
};
use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler};
use iroh::{Endpoint, EndpointAddr, EndpointId};
use prost::Message;
use sha2::{Digest, Sha256};
use tokio::sync::{broadcast, RwLock};
use tokio::task::JoinSet;
use tracing::{debug, error, warn};

use crate::merkle::{
    build_equivocation_proof, verify_consistency_proof, verify_equivocation_signatures, verify_sth,
};

/// ALPN for the Factored Gossip + STH equivocation protocol over Iroh QUIC.
pub const ALPN: &[u8] = b"/dmoe/gossip-sth/1";

const WIRE_TAG_ENVELOPE: u8 = 1;
const WIRE_TAG_EQUIVOCATION: u8 = 2;
const MAX_GOSSIP_BYTES: usize = 32 * 1024 * 1024;
const MAX_OBSERVED_STHS: usize = 4_096;
const MAX_SEEN_ENVELOPES: usize = 10_000;
const MAX_SEEN_ALERTS: usize = 1_024;
const WIRE_SEND_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Default)]
struct BoundedKeySet {
    set: HashSet<String>,
    order: VecDeque<String>,
    cap: usize,
}

impl BoundedKeySet {
    fn new(cap: usize) -> Self {
        Self {
            set: HashSet::new(),
            order: VecDeque::new(),
            cap,
        }
    }

    fn insert(&mut self, key: String) -> bool {
        if !self.set.insert(key.clone()) {
            return false;
        }
        self.order.push_back(key);
        while self.order.len() > self.cap {
            if let Some(old) = self.order.pop_front() {
                self.set.remove(&old);
            }
        }
        true
    }
}

/// Async callback used to fetch an RFC 6962 `ConsistencyProof(old_size, new_size)`
/// whenever a peer observes an STH at a different tree size than its locally stored STH.
pub type ConsistencyFetcher = Arc<
    dyn Fn(u64, u64) -> Pin<Box<dyn Future<Output = Option<ConsistencyProof>> + Send>>
        + Send
        + Sync,
>;

/// Pairwise Factored Gossip engine with piggybacked STH tracking and equivocation alerting.
#[derive(Clone)]
pub struct GossipSth {
    endpoint: Endpoint,
    identity: Arc<KeyPair>,
    coord_pub_key: Arc<RwLock<Option<Vec<u8>>>>,
    known_peers: Arc<RwLock<Vec<EndpointAddr>>>,
    observed_sths: Arc<RwLock<BTreeMap<u64, SignedTreeHead>>>,
    seen_envelopes: Arc<RwLock<BoundedKeySet>>,
    seen_alerts: Arc<RwLock<BoundedKeySet>>,
    consistency_fetcher: Arc<RwLock<Option<ConsistencyFetcher>>>,
    training_halted: Arc<AtomicBool>,
    delta_tx: broadcast::Sender<SparseLoCoEnvelope>,
    alert_tx: broadcast::Sender<EquivocationProof>,
}

impl std::fmt::Debug for GossipSth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GossipSth")
            .field("peer_id", &self.identity.peer_id())
            .field("training_halted", &self.training_halted.load(Ordering::Relaxed))
            .finish()
    }
}

impl GossipSth {
    /// Creates a new `GossipSth` bound to an Iroh `Endpoint` and this node's Ed25519 `KeyPair`.
    pub fn new(
        endpoint: Endpoint,
        identity: KeyPair,
        coord_pub_key: Option<Vec<u8>>,
    ) -> Self {
        let (delta_tx, _) = broadcast::channel(256);
        let (alert_tx, _) = broadcast::channel(64);
        Self {
            endpoint,
            identity: Arc::new(identity),
            coord_pub_key: Arc::new(RwLock::new(coord_pub_key)),
            known_peers: Arc::new(RwLock::new(Vec::new())),
            observed_sths: Arc::new(RwLock::new(BTreeMap::new())),
            seen_envelopes: Arc::new(RwLock::new(BoundedKeySet::new(MAX_SEEN_ENVELOPES))),
            seen_alerts: Arc::new(RwLock::new(BoundedKeySet::new(MAX_SEEN_ALERTS))),
            consistency_fetcher: Arc::new(RwLock::new(None)),
            training_halted: Arc::new(AtomicBool::new(false)),
            delta_tx,
            alert_tx,
        }
    }

    /// Sets or updates the trusted coordinator Ed25519 public key used to verify STHs.
    pub async fn set_coordinator_pub_key(&self, pub_key: Vec<u8>) {
        *self.coord_pub_key.write().await = Some(pub_key);
    }

    /// Registers a peer address for Factored Gossip & EquivocationProof fanout.
    pub async fn add_peer(&self, addr: EndpointAddr) {
        if addr.id == self.endpoint.id() {
            return;
        }
        let mut peers = self.known_peers.write().await;
        if let Some(existing) = peers.iter_mut().find(|p| p.id == addr.id) {
            *existing = addr;
        } else {
            peers.push(addr);
        }
    }

    /// Sets the consistency proof fetcher invoked when observing ordered STHs of different sizes.
    pub async fn set_consistency_fetcher(&self, fetcher: ConsistencyFetcher) {
        *self.consistency_fetcher.write().await = Some(fetcher);
    }

    /// Returns true if an equivocation alert has halted honest training on this peer.
    pub fn is_training_halted(&self) -> bool {
        self.training_halted.load(Ordering::SeqCst)
    }

    /// Subscribes to incoming `SparseLoCoEnvelope` payloads.
    pub fn subscribe_deltas(&self) -> broadcast::Receiver<SparseLoCoEnvelope> {
        self.delta_tx.subscribe()
    }

    /// Subscribes to verified `EquivocationProof` alerts (`OnEquivocationAlert`).
    pub fn subscribe_equivocation_alerts(&self) -> broadcast::Receiver<EquivocationProof> {
        self.alert_tx.subscribe()
    }

    /// Returns the highest-tree-size valid `SignedTreeHead` observed by this peer.
    pub async fn latest_sth(&self) -> Option<SignedTreeHead> {
        self.observed_sths
            .read()
            .await
            .iter()
            .next_back()
            .map(|(_, sth)| sth.clone())
    }

    /// Ingests an STH observed directly from the coordinator or piggybacked on gossip.
    /// If it contradicts any previously observed valid STH, immediately constructs a signed
    /// `EquivocationProof`, sets `training_halted = true`, emits a local alert, and broadcasts
    /// the proof to all known peers over QUIC.
    pub async fn observe_sth(&self, incoming: SignedTreeHead) -> Result<Option<EquivocationProof>> {
        let expected_pk = self.coord_pub_key.read().await.clone();
        verify_sth(&incoming, expected_pk.as_deref())?;

        let existing_snapshot: Vec<(u64, SignedTreeHead)> = self
            .observed_sths
            .read()
            .await
            .iter()
            .map(|(k, v)| (*k, v.clone()))
            .collect();

        // Check 1: Same tree_size with differing root_hash -> immediate cryptographic proof of fork!
        for (sz, prev) in &existing_snapshot {
            if *sz == incoming.tree_size {
                if prev.root_hash != incoming.root_hash {
                    let proof = build_equivocation_proof(
                        &self.identity,
                        prev.clone(),
                        incoming.clone(),
                        "same_size_root_mismatch",
                        None,
                        now_unix_ms(),
                    );
                    self.trigger_and_broadcast_equivocation(proof.clone(), None)
                        .await;
                    return Ok(Some(proof));
                }
                return Ok(None);
            }
        }

        // Check 2: Ordered sizes against adjacent predecessor/successor STHs using RFC 6962 consistency proof.
        let neighbors: Vec<SignedTreeHead> = {
            let map = self.observed_sths.read().await;
            let mut n = Vec::with_capacity(2);
            if let Some((_, prev)) = map.range(..incoming.tree_size).next_back() {
                n.push(prev.clone());
            }
            if let Some((_, next)) = map.range((incoming.tree_size + 1)..).next() {
                n.push(next.clone());
            }
            n
        };
        if !neighbors.is_empty() {
            if let Some(fetcher) = self.consistency_fetcher.read().await.clone() {
                for nb in &neighbors {
                    let (older, newer) = if nb.tree_size < incoming.tree_size {
                        (nb, &incoming)
                    } else {
                        (&incoming, nb)
                    };
                    let Some(cp) = fetcher(older.tree_size, newer.tree_size).await else {
                        bail!(
                            "unable to fetch RFC 6962 consistency proof for {} -> {}; refusing unverified STH",
                            older.tree_size,
                            newer.tree_size
                        );
                    };
                    if verify_consistency_proof(
                        older.tree_size,
                        newer.tree_size,
                        &older.root_hash,
                        &newer.root_hash,
                        &cp.proof_hashes,
                    )
                    .is_err()
                    {
                        let proof = build_equivocation_proof(
                            &self.identity,
                            older.clone(),
                            newer.clone(),
                            "consistency_proof_failed",
                            Some(cp),
                            now_unix_ms(),
                        );
                        self.trigger_and_broadcast_equivocation(proof.clone(), None)
                            .await;
                        return Ok(Some(proof));
                    }
                }
            }
        }

        {
            let mut map = self.observed_sths.write().await;
            map.insert(incoming.tree_size, incoming);
            while map.len() > MAX_OBSERVED_STHS {
                if let Some(&oldest_sz) = map.keys().next() {
                    map.remove(&oldest_sz);
                } else {
                    break;
                }
            }
        }
        Ok(None)
    }

    /// Publishes a `SparseLoCoEnvelope` to peers over QUIC using pairwise Factored Gossip,
    /// piggybacking our latest `SignedTreeHead` if not already set on the envelope.
    pub async fn gossip_delta(&self, mut envelope: SparseLoCoEnvelope) -> Result<u32> {
        if envelope.latest_sth.is_none() {
            envelope.latest_sth = self.latest_sth().await;
        } else if let Some(sth) = envelope.latest_sth.clone() {
            let _ = self.observe_sth(sth).await;
        }

        let key = envelope_dedup_key(&envelope);
        self.seen_envelopes.write().await.insert(key);

        let wire = Arc::new(encode_wire(WIRE_TAG_ENVELOPE, &envelope.encode_to_vec()));
        let peers = self.known_peers.read().await.clone();
        Ok(self.fanout_wire_concurrent(peers, None, wire).await)
    }

    /// Halts local training, notifies local subscribers, and concurrently floods the signed
    /// `EquivocationProof` to every known peer (excluding the peer that sent it to us).
    async fn trigger_and_broadcast_equivocation(
        &self,
        proof: EquivocationProof,
        exclude_peer: Option<EndpointId>,
    ) {
        let alert_key = equivocation_dedup_key(&proof);
        {
            let mut seen = self.seen_alerts.write().await;
            if !seen.insert(alert_key) {
                return;
            }
        }

        error!(
            reason = %proof.reason,
            "EQUIVOCATION DETECTED: halting local training and broadcasting signed EquivocationProof"
        );
        self.training_halted.store(true, Ordering::SeqCst);
        let _ = self.alert_tx.send(proof.clone());

        let wire = Arc::new(encode_wire(WIRE_TAG_EQUIVOCATION, &proof.encode_to_vec()));
        let peers = self.known_peers.read().await.clone();
        let _ = self.fanout_wire_concurrent(peers, exclude_peer, wire).await;
    }

    async fn fanout_wire_concurrent(
        &self,
        peers: Vec<EndpointAddr>,
        exclude_peer: Option<EndpointId>,
        wire: Arc<Vec<u8>>,
    ) -> u32 {
        let mut join_set = JoinSet::new();
        for peer in peers {
            if Some(peer.id) == exclude_peer {
                continue;
            }
            let ep = self.endpoint.clone();
            let w = Arc::clone(&wire);
            join_set.spawn(async move {
                match send_wire_frame(&ep, &peer, &w).await {
                    Ok(()) => true,
                    Err(e) => {
                        warn!(peer = %peer.id, error = %e, "gossip wire send failed");
                        false
                    }
                }
            });
        }
        let mut contacted = 0u32;
        while let Some(res) = join_set.join_next().await {
            if matches!(res, Ok(true)) {
                contacted += 1;
            }
        }
        contacted
    }

    async fn handle_incoming_envelope(&self, envelope: SparseLoCoEnvelope, sender_id: EndpointId) {
        // Always inspect the piggybacked SignedTreeHead FIRST before deduplicating!
        if let Some(sth) = envelope.latest_sth.clone() {
            if let Err(e) = self.observe_sth(sth).await {
                warn!(error = %e, "ignoring invalid piggybacked STH on gossip envelope");
            }
        }

        let key = envelope_dedup_key(&envelope);
        {
            let mut seen = self.seen_envelopes.write().await;
            if !seen.insert(key) {
                return;
            }
        }

        let _ = self.delta_tx.send(envelope.clone());

        // Prevent unauthenticated gossip amplification: only rebroadcast envelopes carrying
        // a valid Ed25519 sender signature over the canonical envelope digest.
        if !verify_envelope_signature(&envelope) {
            debug!(
                sender = %envelope.sender_peer_id,
                "not rebroadcasting unsigned or invalidly signed SparseLoCoEnvelope"
            );
            return;
        }

        // Forward once in Factored Gossip (excluding the sender) so 2-hop topologies still converge.
        let wire = Arc::new(encode_wire(WIRE_TAG_ENVELOPE, &envelope.encode_to_vec()));
        let peers = self.known_peers.read().await.clone();
        let _ = self
            .fanout_wire_concurrent(peers, Some(sender_id), wire)
            .await;
    }

    async fn handle_incoming_equivocation(
        &self,
        proof: EquivocationProof,
        sender_id: EndpointId,
    ) {
        let expected_pk = self.coord_pub_key.read().await.clone();
        let (first, second) = match verify_equivocation_signatures(&proof, expected_pk.as_deref()) {
            Ok(pair) => pair,
            Err(e) => {
                warn!(error = %e, "rejecting EquivocationProof with invalid signatures");
                return;
            }
        };

        if first.tree_size == second.tree_size {
            if first.root_hash == second.root_hash {
                warn!("rejecting EquivocationProof with identical same-size STHs");
                return;
            }
            self.trigger_and_broadcast_equivocation(proof, Some(sender_id))
                .await;
            return;
        }

        // Ordered-size alert: NEVER trust an unsigned third-party `failed_consistency_proof`.
        // Independently fetch and verify RFC 6962 consistency using THIS node's own fetcher!
        let (older, newer) = if first.tree_size < second.tree_size {
            (first, second)
        } else {
            (second, first)
        };
        let Some(fetcher) = self.consistency_fetcher.read().await.clone() else {
            warn!(
                "ignoring ordered-size EquivocationProof without local consistency_fetcher (cannot verify unsigned third-party proof)"
            );
            return;
        };
        let Some(cp) = fetcher(older.tree_size, newer.tree_size).await else {
            warn!("ordered-size EquivocationProof consistency fetch returned None; refusing to halt");
            return;
        };
        if verify_consistency_proof(
            older.tree_size,
            newer.tree_size,
            &older.root_hash,
            &newer.root_hash,
            &cp.proof_hashes,
        )
        .is_ok()
        {
            warn!("rejecting forged ordered-size EquivocationProof: live consistency proof verified cleanly!");
            return;
        }
        self.trigger_and_broadcast_equivocation(proof, Some(sender_id))
            .await;
    }

    async fn serve_connection(&self, conn: Connection) -> Result<()> {
        let remote_id = conn.remote_id();
        loop {
            let (mut send, mut recv) = match conn.accept_bi().await {
                Ok(s) => s,
                Err(_) => break,
            };

            let mut header = [0u8; 5];
            if recv.read_exact(&mut header).await.is_err() {
                break;
            }
            let tag = header[0];
            let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
            if len > MAX_GOSSIP_BYTES {
                let _ = send.write_all(&[0u8]).await;
                let _ = send.finish();
                break;
            }
            let mut body = vec![0u8; len];
            if recv.read_exact(&mut body).await.is_err() {
                break;
            }
            let _ = send.write_all(&[1u8]).await;
            let _ = send.finish();

            let this = self.clone();
            tokio::spawn(async move {
                match tag {
                    WIRE_TAG_ENVELOPE => match SparseLoCoEnvelope::decode(body.as_slice()) {
                        Ok(env) => this.handle_incoming_envelope(env, remote_id).await,
                        Err(e) => debug!(error = %e, "invalid SparseLoCoEnvelope protobuf"),
                    },
                    WIRE_TAG_EQUIVOCATION => match EquivocationProof::decode(body.as_slice()) {
                        Ok(eq) => this.handle_incoming_equivocation(eq, remote_id).await,
                        Err(e) => debug!(error = %e, "invalid EquivocationProof protobuf"),
                    },
                    other => debug!(tag = other, "unknown gossip-sth wire tag"),
                }
            });
        }
        Ok(())
    }
}

impl ProtocolHandler for GossipSth {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let _ = self.serve_connection(connection).await;
        Ok(())
    }
}

fn encode_wire(tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(tag);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

async fn send_wire_frame(endpoint: &Endpoint, peer: &EndpointAddr, wire: &[u8]) -> Result<()> {
    tokio::time::timeout(WIRE_SEND_TIMEOUT, async {
        let conn = endpoint.connect(peer.clone(), ALPN).await?;
        let (mut send, mut recv) = conn.open_bi().await?;
        send.write_all(wire).await?;
        send.finish()?;
        let mut ack = [0u8; 1];
        recv.read_exact(&mut ack).await?;
        if ack[0] != 1 {
            bail!("peer rejected gossip wire frame");
        }
        Ok(())
    })
    .await
    .map_err(|_| anyhow::anyhow!("gossip wire send to {} timed out", peer.id))?
}

/// Verifies `SparseLoCoEnvelope.sender_sig` over the canonical envelope digest (matching Python's
/// `training.sparseloco.canonical_envelope_digest`) to stop unauthenticated gossip amplification.
fn verify_envelope_signature(env: &SparseLoCoEnvelope) -> bool {
    if env.sender_pub_key.len() != 32 || env.sender_sig.len() != 64 {
        return false;
    }
    if env.sender_peer_id != hex::encode(&env.sender_pub_key) {
        return false;
    }
    let mut h = Sha256::new();
    h.update(b"dmoe-sparseloco-envelope-v1:");
    h.update(env.round_id.to_be_bytes());
    h.update(env.expert_group_id.to_be_bytes());
    let sender_b = env.sender_peer_id.as_bytes();
    h.update((sender_b.len() as u32).to_be_bytes());
    h.update(sender_b);
    h.update(&env.sender_pub_key);
    h.update(env.total_tokens_processed.to_be_bytes());
    h.update(env.inner_steps.to_be_bytes());
    let ckpt_b = env.base_checkpoint_blake3.as_bytes();
    h.update((ckpt_b.len() as u32).to_be_bytes());
    h.update(ckpt_b);
    h.update(env.created_unix_ms.to_be_bytes());

    h.update((env.compressed_deltas.len() as u32).to_be_bytes());
    for ch in &env.compressed_deltas {
        let nb = ch.tensor_name.as_bytes();
        h.update((nb.len() as u32).to_be_bytes());
        h.update(nb);
        h.update(ch.total_elements.to_be_bytes());
        h.update(ch.topk_count.to_be_bytes());
        h.update(ch.scale_factor.to_be_bytes());
        h.update(ch.zero_point.to_be_bytes());
        h.update((ch.indices_bytes.len() as u32).to_be_bytes());
        h.update(&ch.indices_bytes);
        h.update((ch.quantized_2bit_values.len() as u32).to_be_bytes());
        h.update(&ch.quantized_2bit_values);
    }

    h.update((env.acked_manifest.len() as u32).to_be_bytes());
    for m in &env.acked_manifest {
        let sb = m.shard_id.as_bytes();
        h.update((sb.len() as u32).to_be_bytes());
        h.update(sb);
        h.update(m.fencing_token.to_be_bytes());
        h.update(m.tokens_processed.to_be_bytes());
        h.update(&m.coordinator_sig);
    }

    h.update((env.sparse_step_hashes.len() as u32).to_be_bytes());
    for c in &env.sparse_step_hashes {
        h.update(c.step_index.to_be_bytes());
        h.update(&c.combined_hash);
    }

    let digest = h.finalize();
    verify_domain(
        &env.sender_pub_key,
        DOMAIN_SPARSELOCO_ENVELOPE,
        &digest,
        &env.sender_sig,
    )
}

fn envelope_dedup_key(env: &SparseLoCoEnvelope) -> String {
    format!(
        "{}:{}:{}:{}",
        env.round_id, env.expert_group_id, env.sender_peer_id, env.created_unix_ms
    )
}

fn equivocation_dedup_key(eq: &EquivocationProof) -> String {
    let f = eq
        .first_sth
        .as_ref()
        .map(|s| format!("{}:{}", s.tree_size, hex::encode(&s.root_hash)))
        .unwrap_or_default();
    let s = eq
        .second_sth
        .as_ref()
        .map(|s| format!("{}:{}", s.tree_size, hex::encode(&s.root_hash)))
        .unwrap_or_default();
    if f <= s {
        format!("{f}|{s}")
    } else {
        format!("{s}|{f}")
    }
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
