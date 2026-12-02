//! Content-addressed BLAKE3 Merkle DAG checkpoint chunking and multi-peer parallel
//! swarming over Iroh QUIC streams. Zero checkpoint bytes ever traverse the coordinator.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use anyhow::{anyhow, bail, Context, Result};
use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler};
use iroh::{Endpoint, EndpointAddr};
use serde::{Deserialize, Serialize};
use tokio::fs;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::RwLock;
use tokio::task::JoinSet;
use tracing::{debug, warn};

/// ALPN for the dmoe BLAKE3 Merkle DAG swarming protocol over Iroh QUIC.
pub const ALPN: &[u8] = b"/dmoe/dag-swarm/1";

/// Default chunk size (256 KiB -> ~200 chunks per 50 MB checkpoint for parallel swarming).
pub const DEFAULT_CHUNK_SIZE: usize = 256 * 1024;

const MAX_MANIFEST_BYTES: usize = 16 * 1024 * 1024;
const MAX_CHUNK_BYTES: usize = 4 * 1024 * 1024;

const MSG_GET_MANIFEST: u8 = 1;
const MSG_GET_CHUNK: u8 = 2;

const RESP_OK: u8 = 0;
const RESP_NOT_FOUND: u8 = 1;

static TMP_WRITE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Validates that `hash_key` is a canonical 64-character lowercase hexadecimal BLAKE3 digest.
/// Prevents `../` path traversal and arbitrary `.json`/`.bin` reads outside `storage_dir`.
pub fn validate_blake3_hex(hash_key: &str) -> Result<()> {
    if hash_key.len() != 64
        || !hash_key
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        bail!("invalid BLAKE3 hex key (must be 64 lowercase hex chars)");
    }
    Ok(())
}

/// Atomically writes `data` to `path` via a sibling temp file + rename so concurrent readers
/// never observe partially written chunks or manifests.
async fn atomic_write_file(path: &Path, data: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("missing parent directory for {}", path.display()))?;
    let seq = TMP_WRITE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        ".tmp-{}-{}-{seq}",
        std::process::id(),
        path.file_name().and_then(|n| n.to_str()).unwrap_or("blob")
    );
    let tmp_path = parent.join(tmp_name);
    fs::write(&tmp_path, data).await?;
    if let Err(e) = fs::rename(&tmp_path, path).await {
        let _ = fs::remove_file(&tmp_path).await;
        return Err(e.into());
    }
    Ok(())
}

/// Content-addressed BLAKE3 Merkle DAG manifest describing a chunked checkpoint.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DagManifest {
    pub version: u32,
    pub total_bytes: u64,
    pub chunk_size: u32,
    pub file_blake3: String,
    pub chunk_hashes: Vec<String>,
}

/// Summary returned after inserting a checkpoint into the local DAG store.
#[derive(Debug, Clone)]
pub struct PutCheckpointResult {
    pub blake3_root: String,
    pub file_blake3: String,
    pub total_bytes: u64,
    pub num_chunks: usize,
}

/// Summary returned after swarming and verifying a checkpoint from peers.
#[derive(Debug, Clone)]
pub struct SwarmCheckpointResult {
    pub blake3_root: String,
    pub file_blake3: String,
    pub total_bytes: u64,
    pub verified: bool,
    pub chunks_fetched: usize,
}

/// Transfer counters proving P2P data-plane activity without coordinator involvement.
#[derive(Debug, Default)]
pub struct SwarmMetrics {
    pub bytes_sent: AtomicU64,
    pub bytes_received: AtomicU64,
    pub chunks_served: AtomicU64,
    pub chunks_fetched: AtomicU64,
}

/// Local disk-backed content-addressed BLAKE3 DAG store + Iroh QUIC protocol handler.
#[derive(Debug, Clone)]
pub struct DagSwarm {
    root_dir: PathBuf,
    chunk_size: usize,
    manifests: Arc<RwLock<HashMap<String, Vec<u8>>>>,
    metrics: Arc<SwarmMetrics>,
}

impl DagSwarm {
    /// Creates a new `DagSwarm` backed by `storage_dir`.
    pub async fn new(storage_dir: impl AsRef<Path>) -> Result<Self> {
        let root_dir = storage_dir.as_ref().to_path_buf();
        fs::create_dir_all(root_dir.join("manifests")).await?;
        fs::create_dir_all(root_dir.join("chunks")).await?;
        Ok(Self {
            root_dir,
            chunk_size: DEFAULT_CHUNK_SIZE,
            manifests: Arc::new(RwLock::new(HashMap::new())),
            metrics: Arc::new(SwarmMetrics::default()),
        })
    }

    /// Returns P2P transfer metrics for observability and tests.
    pub fn metrics(&self) -> Arc<SwarmMetrics> {
        Arc::clone(&self.metrics)
    }

    fn manifest_path(&self, root_hash: &str) -> PathBuf {
        self.root_dir
            .join("manifests")
            .join(format!("{root_hash}.json"))
    }

    fn chunk_path(&self, chunk_hash: &str) -> PathBuf {
        self.root_dir
            .join("chunks")
            .join(format!("{chunk_hash}.bin"))
    }

    /// Chunks a local checkpoint file into content-addressed BLAKE3 chunks and writes its DAG manifest.
    pub async fn put_file(&self, local_path: impl AsRef<Path>) -> Result<PutCheckpointResult> {
        let mut file = fs::File::open(local_path.as_ref())
            .await
            .with_context(|| format!("open checkpoint {}", local_path.as_ref().display()))?;

        let mut file_hasher = blake3::Hasher::new();
        let mut chunk_hashes = Vec::new();
        let mut total_bytes: u64 = 0;
        let mut buf = vec![0u8; self.chunk_size];

        loop {
            let n = read_full_chunk(&mut file, &mut buf).await?;
            if n == 0 {
                break;
            }
            let slice = &buf[..n];
            file_hasher.update(slice);
            let chunk_hash = blake3::hash(slice).to_hex().to_string();
            let cpath = self.chunk_path(&chunk_hash);
            if !fs::try_exists(&cpath).await.unwrap_or(false) {
                atomic_write_file(&cpath, slice).await?;
            }
            chunk_hashes.push(chunk_hash);
            total_bytes += n as u64;
        }

        let file_blake3 = file_hasher.finalize().to_hex().to_string();
        let manifest = DagManifest {
            version: 1,
            total_bytes,
            chunk_size: self.chunk_size as u32,
            file_blake3: file_blake3.clone(),
            chunk_hashes,
        };
        let manifest_bytes = serde_json::to_vec(&manifest)?;
        let blake3_root = blake3::hash(&manifest_bytes).to_hex().to_string();

        atomic_write_file(&self.manifest_path(&blake3_root), &manifest_bytes).await?;
        self.manifests
            .write()
            .await
            .insert(blake3_root.clone(), manifest_bytes);

        Ok(PutCheckpointResult {
            blake3_root,
            file_blake3,
            total_bytes,
            num_chunks: manifest.chunk_hashes.len(),
        })
    }

    /// Loads raw verified manifest bytes if stored locally.
    pub async fn get_manifest_bytes(&self, root_hash: &str) -> Result<Option<Vec<u8>>> {
        validate_blake3_hex(root_hash)?;
        if let Some(cached) = self.manifests.read().await.get(root_hash) {
            return Ok(Some(cached.clone()));
        }
        let path = self.manifest_path(root_hash);
        if !fs::try_exists(&path).await.unwrap_or(false) {
            return Ok(None);
        }
        let meta = fs::metadata(&path).await?;
        if meta.len() as usize > MAX_MANIFEST_BYTES {
            bail!("local manifest {root_hash} exceeds max size");
        }
        let bytes = fs::read(&path).await?;
        if blake3::hash(&bytes).to_hex().as_str() != root_hash {
            bail!("local manifest {root_hash} failed BLAKE3 integrity check");
        }
        self.manifests
            .write()
            .await
            .insert(root_hash.to_string(), bytes.clone());
        Ok(Some(bytes))
    }

    /// Reads a local verified chunk if present.
    pub async fn get_chunk_bytes(&self, chunk_hash: &str) -> Result<Option<Vec<u8>>> {
        validate_blake3_hex(chunk_hash)?;
        let path = self.chunk_path(chunk_hash);
        if !fs::try_exists(&path).await.unwrap_or(false) {
            return Ok(None);
        }
        let meta = fs::metadata(&path).await?;
        if meta.len() as usize > MAX_CHUNK_BYTES {
            bail!("local chunk {chunk_hash} exceeds max size");
        }
        let bytes = fs::read(&path).await?;
        if blake3::hash(&bytes).to_hex().as_str() != chunk_hash {
            bail!("local chunk {chunk_hash} failed BLAKE3 integrity check");
        }
        Ok(Some(bytes))
    }

    /// Swarms all missing chunks of `blake3_root` in parallel across `peers` over Iroh QUIC,
    /// verifies every chunk and whole-file BLAKE3 digest, caches locally for re-seeding,
    /// and writes the verified checkpoint to `output_path`.
    pub async fn swarm_checkpoint(
        &self,
        endpoint: &Endpoint,
        blake3_root: &str,
        peers: &[EndpointAddr],
        output_path: impl AsRef<Path>,
        max_concurrency: usize,
    ) -> Result<SwarmCheckpointResult> {
        validate_blake3_hex(blake3_root)?;
        if peers.is_empty() && self.get_manifest_bytes(blake3_root).await?.is_none() {
            bail!("no peers provided to swarm checkpoint {blake3_root}");
        }

        // Open QUIC connections to reachable peers concurrently.
        let mut conns: Vec<Connection> = Vec::new();
        for addr in peers {
            if addr.id == endpoint.id() {
                continue;
            }
            match endpoint.connect(addr.clone(), ALPN).await {
                Ok(conn) => conns.push(conn),
                Err(e) => warn!(peer = %addr.id, error = %e, "failed to connect to dag-swarm peer"),
            }
        }

        // 1. Fetch & BLAKE3-verify the DAG manifest.
        let manifest_bytes = match self.get_manifest_bytes(blake3_root).await? {
            Some(b) => b,
            None => {
                let mut fetched = None;
                for conn in &conns {
                    if let Ok(Some(bytes)) = fetch_manifest_from_conn(conn, blake3_root).await {
                        if blake3::hash(&bytes).to_hex().as_str() == blake3_root {
                            fetched = Some(bytes);
                            break;
                        }
                        warn!("peer returned corrupted manifest for {blake3_root}");
                    }
                }
                let bytes = fetched.ok_or_else(|| {
                    anyhow!("unable to fetch valid manifest {blake3_root} from any peer")
                })?;
                atomic_write_file(&self.manifest_path(blake3_root), &bytes).await?;
                self.manifests
                    .write()
                    .await
                    .insert(blake3_root.to_string(), bytes.clone());
                self.metrics
                    .bytes_received
                    .fetch_add(bytes.len() as u64, Ordering::Relaxed);
                bytes
            }
        };

        let manifest: DagManifest = serde_json::from_slice(&manifest_bytes)?;
        validate_blake3_hex(&manifest.file_blake3)?;
        for h in &manifest.chunk_hashes {
            validate_blake3_hex(h)?;
        }

        // 2. Deduplicate missing chunks and swarm them in parallel across all peer connections.
        let mut missing_set = HashSet::new();
        let mut missing_chunks = Vec::new();
        for h in &manifest.chunk_hashes {
            if missing_set.insert(h.clone()) && !fs::try_exists(self.chunk_path(h)).await.unwrap_or(false) {
                missing_chunks.push(h.clone());
            }
        }

        let mut chunks_fetched = 0usize;
        if !missing_chunks.is_empty() {
            if conns.is_empty() {
                bail!("missing {} chunks but no connected peers", missing_chunks.len());
            }
            let concurrency = max_concurrency.max(1).min(missing_chunks.len()).min(32);
            let conns = Arc::new(conns);
            let mut join_set = JoinSet::new();
            let mut next_idx = 0usize;

            while next_idx < missing_chunks.len() || !join_set.is_empty() {
                while join_set.len() < concurrency && next_idx < missing_chunks.len() {
                    let chunk_hash = missing_chunks[next_idx].clone();
                    let start_peer = next_idx % conns.len();
                    next_idx += 1;

                    let conns_ref = Arc::clone(&conns);
                    let store_path = self.chunk_path(&chunk_hash);
                    let metrics = Arc::clone(&self.metrics);

                    join_set.spawn(async move {
                        let n_peers = conns_ref.len();
                        for attempt in 0..n_peers {
                            let conn = &conns_ref[(start_peer + attempt) % n_peers];
                            match fetch_chunk_from_conn(conn, &chunk_hash).await {
                                Ok(Some(data)) => {
                                    let actual = blake3::hash(&data).to_hex().to_string();
                                    if actual != chunk_hash {
                                        warn!(
                                            expected = %chunk_hash,
                                            actual = %actual,
                                            "rejecting corrupted chunk from peer"
                                        );
                                        continue;
                                    }
                                    atomic_write_file(&store_path, &data).await?;
                                    metrics
                                        .bytes_received
                                        .fetch_add(data.len() as u64, Ordering::Relaxed);
                                    metrics.chunks_fetched.fetch_add(1, Ordering::Relaxed);
                                    return Ok::<(), anyhow::Error>(());
                                }
                                Ok(None) => continue,
                                Err(e) => {
                                    debug!(chunk = %chunk_hash, error = %e, "chunk fetch attempt failed");
                                    continue;
                                }
                            }
                        }
                        bail!("failed to fetch verified chunk {chunk_hash} from any peer")
                    });
                }

                if let Some(res) = join_set.join_next().await {
                    res??;
                    chunks_fetched += 1;
                }
            }
        }

        // 3. Reassemble output file and verify complete file BLAKE3 hash & byte length.
        if let Some(parent) = output_path.as_ref().parent() {
            fs::create_dir_all(parent).await?;
        }
        let mut out_file = fs::File::create(output_path.as_ref()).await?;
        let mut file_hasher = blake3::Hasher::new();
        let mut written: u64 = 0;

        for ch in &manifest.chunk_hashes {
            let data = self
                .get_chunk_bytes(ch)
                .await?
                .ok_or_else(|| anyhow!("missing chunk {ch} during assembly"))?;
            file_hasher.update(&data);
            out_file.write_all(&data).await?;
            written += data.len() as u64;
        }
        out_file.flush().await?;

        let actual_file_hash = file_hasher.finalize().to_hex().to_string();
        if written != manifest.total_bytes || actual_file_hash != manifest.file_blake3 {
            bail!(
                "checkpoint verification failed: bytes {written}/{} hash {actual_file_hash}/{}",
                manifest.total_bytes,
                manifest.file_blake3
            );
        }

        Ok(SwarmCheckpointResult {
            blake3_root: blake3_root.to_string(),
            file_blake3: actual_file_hash,
            total_bytes: written,
            verified: true,
            chunks_fetched,
        })
    }

    async fn serve_connection(&self, conn: Connection) -> Result<()> {
        loop {
            let (mut send, mut recv) = match conn.accept_bi().await {
                Ok(streams) => streams,
                Err(_) => break,
            };

            let store = self.clone();
            tokio::spawn(async move {
                if let Err(e) = store.handle_stream(&mut send, &mut recv).await {
                    debug!(error = %e, "dag-swarm stream closed");
                }
            });
        }
        Ok(())
    }

    async fn handle_stream(
        &self,
        send: &mut iroh::endpoint::SendStream,
        recv: &mut iroh::endpoint::RecvStream,
    ) -> Result<()> {
        let mut tag_buf = [0u8; 1];
        recv.read_exact(&mut tag_buf).await?;
        let mut key_len_buf = [0u8; 2];
        recv.read_exact(&mut key_len_buf).await?;
        let key_len = u16::from_be_bytes(key_len_buf) as usize;
        if key_len == 0 || key_len > 128 {
            bail!("invalid hash key length {key_len}");
        }
        let mut key_bytes = vec![0u8; key_len];
        recv.read_exact(&mut key_bytes).await?;
        let hash_key = String::from_utf8(key_bytes)?;
        if validate_blake3_hex(&hash_key).is_err() {
            send.write_all(&[RESP_NOT_FOUND]).await?;
            send.finish()?;
            bail!("rejected non-canonical hash key in dag-swarm stream");
        }

        match tag_buf[0] {
            MSG_GET_MANIFEST => match self.get_manifest_bytes(&hash_key).await? {
                Some(bytes) => {
                    send.write_all(&[RESP_OK]).await?;
                    send.write_all(&(bytes.len() as u32).to_be_bytes()).await?;
                    send.write_all(&bytes).await?;
                    send.finish()?;
                    self.metrics
                        .bytes_sent
                        .fetch_add(bytes.len() as u64, Ordering::Relaxed);
                }
                None => {
                    send.write_all(&[RESP_NOT_FOUND]).await?;
                    send.finish()?;
                }
            },
            MSG_GET_CHUNK => match self.get_chunk_bytes(&hash_key).await? {
                Some(bytes) => {
                    send.write_all(&[RESP_OK]).await?;
                    send.write_all(&(bytes.len() as u32).to_be_bytes()).await?;
                    send.write_all(&bytes).await?;
                    send.finish()?;
                    self.metrics
                        .bytes_sent
                        .fetch_add(bytes.len() as u64, Ordering::Relaxed);
                    self.metrics.chunks_served.fetch_add(1, Ordering::Relaxed);
                }
                None => {
                    send.write_all(&[RESP_NOT_FOUND]).await?;
                    send.finish()?;
                }
            },
            other => bail!("unknown dag-swarm request tag {other}"),
        }
        Ok(())
    }
}

impl ProtocolHandler for DagSwarm {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let _ = self.serve_connection(connection).await;
        Ok(())
    }
}

async fn read_full_chunk(file: &mut fs::File, buf: &mut [u8]) -> Result<usize> {
    let mut offset = 0;
    while offset < buf.len() {
        let n = file.read(&mut buf[offset..]).await?;
        if n == 0 {
            break;
        }
        offset += n;
    }
    Ok(offset)
}

async fn fetch_manifest_from_conn(conn: &Connection, root_hash: &str) -> Result<Option<Vec<u8>>> {
    fetch_blob_from_conn(conn, MSG_GET_MANIFEST, root_hash, MAX_MANIFEST_BYTES).await
}

async fn fetch_chunk_from_conn(conn: &Connection, chunk_hash: &str) -> Result<Option<Vec<u8>>> {
    fetch_blob_from_conn(conn, MSG_GET_CHUNK, chunk_hash, MAX_CHUNK_BYTES).await
}

async fn fetch_blob_from_conn(
    conn: &Connection,
    tag: u8,
    hash_key: &str,
    max_len: usize,
) -> Result<Option<Vec<u8>>> {
    let (mut send, mut recv) = conn.open_bi().await?;
    let key_bytes = hash_key.as_bytes();
    send.write_all(&[tag]).await?;
    send.write_all(&(key_bytes.len() as u16).to_be_bytes())
        .await?;
    send.write_all(key_bytes).await?;
    send.finish()?;

    let mut status = [0u8; 1];
    recv.read_exact(&mut status).await?;
    if status[0] != RESP_OK {
        return Ok(None);
    }

    let mut len_buf = [0u8; 4];
    recv.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > max_len {
        bail!("blob payload length {len} exceeds maximum {max_len}");
    }
    let mut data = vec![0u8; len];
    recv.read_exact(&mut data).await?;
    Ok(Some(data))
}
