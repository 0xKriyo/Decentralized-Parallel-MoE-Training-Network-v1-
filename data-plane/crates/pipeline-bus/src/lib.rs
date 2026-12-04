//! Low-latency bidirectional Iroh QUIC streams for Tier 2 inter-stage forward
//! activations and backward gradients, with BLAKE3 checksums and instant stream
//! cancellation on fail-fast pipeline abort.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use anyhow::{bail, Result};
use dmoe_common::proto::dmoe::dataplane::v1::PipelineFrame;
use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler};
use iroh::{Endpoint, EndpointAddr, EndpointId};
use prost::Message;
use tokio::sync::{broadcast, RwLock};
use tracing::{debug, warn};

/// ALPN for the Tier 2 inter-stage QUIC activation/gradient bus.
pub const ALPN: &[u8] = b"/dmoe/pipeline-bus/1";

const MAX_FRAME_BYTES: usize = 64 * 1024 * 1024;
const ABORT_ERROR_CODE: u32 = 0xD0E1;

/// Bidirectional QUIC transport for Tier 2 pipeline stages.
#[derive(Debug, Clone)]
pub struct PipelineBus {
    inbound_tx: broadcast::Sender<PipelineFrame>,
    /// Active outbound/inbound QUIC connections keyed by `(round_id, pipeline_id, peer_id)` for fail-fast cancellation.
    active_conns: Arc<RwLock<HashMap<(u64, u32, EndpointId), Connection>>>,
    /// Authorized peer Iroh EndpointIds per `(round_id, pipeline_id)` to prevent spoofed frames/aborts.
    authorized_peers: Arc<RwLock<HashMap<(u64, u32), HashSet<EndpointId>>>>,
    bytes_sent: Arc<AtomicU64>,
    bytes_recv: Arc<AtomicU64>,
    frames_sent: Arc<AtomicU64>,
    frames_recv: Arc<AtomicU64>,
}

impl Default for PipelineBus {
    fn default() -> Self {
        Self::new()
    }
}

impl PipelineBus {
    /// Creates a new `PipelineBus`.
    pub fn new() -> Self {
        let (inbound_tx, _) = broadcast::channel(256);
        Self {
            inbound_tx,
            active_conns: Arc::new(RwLock::new(HashMap::new())),
            authorized_peers: Arc::new(RwLock::new(HashMap::new())),
            bytes_sent: Arc::new(AtomicU64::new(0)),
            bytes_recv: Arc::new(AtomicU64::new(0)),
            frames_sent: Arc::new(AtomicU64::new(0)),
            frames_recv: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn bytes_sent(&self) -> u64 {
        self.bytes_sent.load(Ordering::Relaxed)
    }

    pub fn bytes_recv(&self) -> u64 {
        self.bytes_recv.load(Ordering::Relaxed)
    }

    pub fn frames_sent(&self) -> u64 {
        self.frames_sent.load(Ordering::Relaxed)
    }

    pub fn frames_recv(&self) -> u64 {
        self.frames_recv.load(Ordering::Relaxed)
    }

    /// Authorizes `peer_id` to send frames and abort signals for `(round_id, pipeline_id)`.
    pub async fn authorize_peer(&self, round_id: u64, pipeline_id: u32, peer_id: EndpointId) {
        self.authorized_peers
            .write()
            .await
            .entry((round_id, pipeline_id))
            .or_default()
            .insert(peer_id);
    }

    /// Subscribes to all incoming verified `PipelineFrame` messages.
    pub fn subscribe(&self) -> broadcast::Receiver<PipelineFrame> {
        self.inbound_tx.subscribe()
    }

    /// Sends a `PipelineFrame` directly over an Iroh QUIC bidirectional stream to `target`.
    /// Computes the BLAKE3 payload checksum automatically if omitted.
    pub async fn send_frame(
        &self,
        endpoint: &Endpoint,
        target: &EndpointAddr,
        mut frame: PipelineFrame,
    ) -> Result<()> {
        if frame.blake3_checksum.is_empty() {
            frame.blake3_checksum = blake3::hash(&frame.payload).as_bytes().to_vec();
        }
        let encoded = frame.encode_to_vec();
        if encoded.len() > MAX_FRAME_BYTES {
            bail!("pipeline frame {} bytes exceeds limit", encoded.len());
        }

        let key = (frame.round_id, frame.pipeline_id, target.id);
        let conn = self.get_or_connect(endpoint, target, key).await?;

        let (mut send, mut recv) = conn.open_bi().await?;
        send.write_all(&(encoded.len() as u32).to_be_bytes())
            .await?;
        send.write_all(&encoded).await?;
        send.finish()?;

        // Wait for 1-byte stream ACK to ensure low-latency delivery confirmation.
        let mut ack = [0u8; 1];
        recv.read_exact(&mut ack).await?;
        if ack[0] != 1 {
            bail!("remote stage rejected pipeline frame (checksum or abort)");
        }
        self.bytes_sent
            .fetch_add((4 + encoded.len()) as u64, Ordering::Relaxed);
        self.frames_sent.fetch_add(1, Ordering::Relaxed);

        if frame.abort_signal {
            self.abort_pipeline(frame.round_id, frame.pipeline_id).await;
        }
        Ok(())
    }

    /// Immediately cancels and closes all active QUIC connections for `(round_id, pipeline_id)`.
    pub async fn abort_pipeline(&self, round_id: u64, pipeline_id: u32) {
        let mut map = self.active_conns.write().await;
        let to_remove: Vec<(u64, u32, EndpointId)> = map
            .keys()
            .copied()
            .filter(|(r, p, _)| *r == round_id && *p == pipeline_id)
            .collect();
        for key in to_remove {
            if let Some(conn) = map.remove(&key) {
                conn.close(ABORT_ERROR_CODE.into(), b"tier2-fail-fast-abort");
            }
        }
    }

    async fn get_or_connect(
        &self,
        endpoint: &Endpoint,
        target: &EndpointAddr,
        key: (u64, u32, EndpointId),
    ) -> Result<Connection> {
        if let Some(existing) = self.active_conns.read().await.get(&key) {
            if existing.close_reason().is_none() {
                return Ok(existing.clone());
            }
        }
        let conn = endpoint.connect(target.clone(), ALPN).await?;
        self.active_conns.write().await.insert(key, conn.clone());
        Ok(conn)
    }

    async fn serve_connection(&self, conn: Connection) -> Result<()> {
        let remote_id = conn.remote_id();
        loop {
            let (mut send, mut recv) = match conn.accept_bi().await {
                Ok(streams) => streams,
                Err(_) => break,
            };

            let mut len_buf = [0u8; 4];
            if recv.read_exact(&mut len_buf).await.is_err() {
                break;
            }
            let len = u32::from_be_bytes(len_buf) as usize;
            if len > MAX_FRAME_BYTES {
                let _ = send.write_all(&[0u8]).await;
                let _ = send.finish();
                break;
            }
            let mut payload = vec![0u8; len];
            if recv.read_exact(&mut payload).await.is_err() {
                break;
            }

            let frame = match PipelineFrame::decode(payload.as_slice()) {
                Ok(f) => f,
                Err(e) => {
                    warn!(error = %e, "failed to decode PipelineFrame");
                    let _ = send.write_all(&[0u8]).await;
                    let _ = send.finish();
                    continue;
                }
            };

            // Enforce pipeline peer authorization: only peers registered for (round_id, pipeline_id)
            // may deliver tensor frames or trigger fail-fast abort signals.
            let is_authorized = self
                .authorized_peers
                .read()
                .await
                .get(&(frame.round_id, frame.pipeline_id))
                .map(|peers| peers.contains(&remote_id))
                .unwrap_or(false);
            if !is_authorized {
                warn!(
                    remote = %remote_id,
                    round_id = frame.round_id,
                    pipeline_id = frame.pipeline_id,
                    abort = frame.abort_signal,
                    "rejecting unauthorized PipelineFrame from peer not in pipeline"
                );
                let _ = send.write_all(&[0u8]).await;
                let _ = send.finish();
                continue;
            }

            // Require valid 32-byte BLAKE3 checksum on all non-abort frames (and whenever supplied).
            if !frame.abort_signal || !frame.blake3_checksum.is_empty() {
                if frame.blake3_checksum.len() != 32 {
                    warn!("rejecting PipelineFrame missing 32-byte BLAKE3 checksum");
                    let _ = send.write_all(&[0u8]).await;
                    let _ = send.finish();
                    continue;
                }
                let actual = blake3::hash(&frame.payload);
                if actual.as_bytes() != frame.blake3_checksum.as_slice() {
                    warn!("rejecting PipelineFrame with invalid BLAKE3 checksum");
                    let _ = send.write_all(&[0u8]).await;
                    let _ = send.finish();
                    continue;
                }
            }

            let key = (frame.round_id, frame.pipeline_id, remote_id);
            self.active_conns.write().await.insert(key, conn.clone());

            let is_abort = frame.abort_signal;
            let r_id = frame.round_id;
            let p_id = frame.pipeline_id;

            let _ = self.inbound_tx.send(frame);
            self.bytes_recv
                .fetch_add((4 + payload.len()) as u64, Ordering::Relaxed);
            self.frames_recv.fetch_add(1, Ordering::Relaxed);
            let _ = send.write_all(&[1u8]).await;
            let _ = send.finish();

            if is_abort {
                debug!(round_id = r_id, pipeline_id = p_id, "received fail-fast abort signal");
                // Allow peer's recv stream to observe the 1-byte ACK before tearing down the QUIC connection.
                let _ = tokio::time::timeout(
                    std::time::Duration::from_millis(200),
                    send.stopped(),
                )
                .await;
                self.abort_pipeline(r_id, p_id).await;
                break;
            }
        }
        Ok(())
    }
}

impl ProtocolHandler for PipelineBus {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let _ = self.serve_connection(connection).await;
        Ok(())
    }
}
