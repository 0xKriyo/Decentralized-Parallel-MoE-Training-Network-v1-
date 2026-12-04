//! Pure P2P Data Plane daemon exposing a local Unix-domain socket (and optional TCP)
//! gRPC API (`MeshDaemonService`) to the Python worker, backed by a single multiplexed
//! Iroh QUIC endpoint serving `dag-swarm`, `pipeline-bus`, and `gossip-sth`.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use dag_swarm::DagSwarm;
use dmoe_common::crypto::KeyPair;
use dmoe_common::proto::dmoe::dataplane::v1::mesh_daemon_service_server::{
    MeshDaemonService, MeshDaemonServiceServer,
};
use dmoe_common::proto::dmoe::dataplane::v1::{
    GossipDeltaRequest, GossipDeltaResponse, PipelineAck, PutCheckpointRequest,
    PutCheckpointResponse, RecvPipelineTensorRequest, RecvPipelineTensorResponse,
    SendPipelineTensorRequest, SendPipelineTensorResponse, SubscribeDeltasRequest,
    SubscribeDeltasResponse, SubscribeEquivocationAlertsRequest,
    SubscribeEquivocationAlertsResponse, SwarmCheckpointRequest, SwarmCheckpointResponse,
};
use gossip_sth::GossipSth;
use iroh::endpoint::presets;
use iroh::protocol::Router;
use iroh::{Endpoint, EndpointAddr, SecretKey};
use pipeline_bus::PipelineBus;
use tokio::net::UnixListener;
use tokio::sync::{oneshot, RwLock};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::{BroadcastStream, UnixListenerStream};
use tokio_stream::{Stream, StreamExt};
use tonic::{Request, Response, Status};
use tracing::info;

/// Configuration for a local P2P `MeshNode`.
#[derive(Debug, Clone)]
pub struct MeshConfig {
    pub identity_seed: [u8; 32],
    pub storage_dir: PathBuf,
    /// Dedicated checkpoint directory confining `PutCheckpoint` and `SwarmCheckpoint` paths
    /// so a compromised sandboxed worker cannot read/overwrite arbitrary host files.
    /// Defaults to `storage_dir/checkpoints` when `None`.
    pub checkpoint_dir: Option<PathBuf>,
    pub uds_path: Option<PathBuf>,
    pub bind_addr: Option<SocketAddr>,
    pub coordinator_pub_key: Option<Vec<u8>>,
    /// When true, uses `presets::N0` (Iroh relay fallback + UDP hole punching).
    /// When false, uses `presets::Minimal` (direct QUIC over local/LAN sockets for offline/sim tests).
    pub enable_relay: bool,
}

/// Resolves a user-supplied checkpoint path strictly inside `allowed_root`, rejecting
/// `..` traversal, NUL bytes, and symlinks escaping `allowed_root`.
pub fn resolve_confined_path(
    allowed_root: &Path,
    raw_path: &str,
    must_exist: bool,
) -> Result<PathBuf> {
    if raw_path.is_empty() || raw_path.contains('\0') {
        return Err(anyhow!("invalid empty or NUL-containing path"));
    }
    let candidate = Path::new(raw_path);
    for comp in candidate.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(anyhow!("path traversal ('..') is forbidden"));
        }
    }
    let root_canon = std::fs::canonicalize(allowed_root).with_context(|| {
        format!(
            "canonicalize checkpoint root {}",
            allowed_root.display()
        )
    })?;
    let joined = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        root_canon.join(candidate)
    };

    if must_exist {
        let target_canon = std::fs::canonicalize(&joined)
            .with_context(|| format!("resolve checkpoint file {}", joined.display()))?;
        if !target_canon.starts_with(&root_canon) {
            return Err(anyhow!(
                "path {} escapes allowed checkpoint directory {}",
                raw_path,
                root_canon.display()
            ));
        }
        return Ok(target_canon);
    }

    // For output files that may not yet exist, verify the deepest existing ancestor stays inside `root_canon`.
    let file_name = joined
        .file_name()
        .ok_or_else(|| anyhow!("output_path must include a filename"))?;
    let parent = joined
        .parent()
        .ok_or_else(|| anyhow!("output_path missing parent directory"))?;

    let mut existing = parent.to_path_buf();
    let mut suffix_components = Vec::new();
    while !existing.exists() {
        let Some(name) = existing.file_name() else {
            return Err(anyhow!(
                "output_path {} escapes allowed checkpoint directory",
                raw_path
            ));
        };
        suffix_components.push(name.to_os_string());
        let Some(next) = existing.parent() else {
            return Err(anyhow!(
                "output_path {} escapes allowed checkpoint directory",
                raw_path
            ));
        };
        existing = next.to_path_buf();
    }
    let existing_canon = std::fs::canonicalize(&existing)?;
    if !existing_canon.starts_with(&root_canon) {
        return Err(anyhow!(
            "output_path {} escapes allowed checkpoint directory {}",
            raw_path,
            root_canon.display()
        ));
    }
    let mut resolved = existing_canon;
    for comp in suffix_components.into_iter().rev() {
        resolved.push(comp);
    }
    resolved.push(file_name);
    if !resolved.starts_with(&root_canon) {
        return Err(anyhow!(
            "output_path {} escapes allowed checkpoint directory",
            raw_path
        ));
    }
    // If output already exists as a symlink, refuse to follow symlinks escaping root.
    if let Ok(meta) = std::fs::symlink_metadata(&resolved) {
        if meta.file_type().is_symlink() {
            return Err(anyhow!("refusing to overwrite symlink at {}", resolved.display()));
        }
    }
    Ok(resolved)
}

/// Live P2P data-plane node hosting Iroh QUIC protocols + local gRPC bridge.
pub struct MeshNode {
    endpoint: Endpoint,
    router: Router,
    dag_swarm: DagSwarm,
    pipeline_bus: PipelineBus,
    gossip_sth: GossipSth,
    peer_directory: Arc<RwLock<HashMap<String, EndpointAddr>>>,
    stage_routes: Arc<RwLock<HashMap<(u64, u32, u32), EndpointAddr>>>,
    uds_path: Option<PathBuf>,
    grpc_shutdown_tx: Option<oneshot::Sender<()>>,
    grpc_task: Option<JoinHandle<()>>,
}

impl MeshNode {
    /// Boots an Iroh QUIC endpoint, spawns the ALPN protocol router, and starts the local Unix-socket gRPC server.
    pub async fn start(cfg: MeshConfig) -> Result<Self> {
        let keypair = KeyPair::from_seed(&cfg.identity_seed)
            .map_err(|e| anyhow!("invalid identity seed: {e}"))?;
        let secret_key = SecretKey::from_bytes(&cfg.identity_seed);

        let alpns = vec![
            dag_swarm::ALPN.to_vec(),
            pipeline_bus::ALPN.to_vec(),
            gossip_sth::ALPN.to_vec(),
        ];

        let endpoint = if cfg.enable_relay {
            let mut b = Endpoint::builder(presets::N0)
                .secret_key(secret_key)
                .alpns(alpns);
            if let Some(addr) = cfg.bind_addr {
                b = b.bind_addr(addr)?;
            }
            b.bind().await?
        } else {
            let bind = cfg
                .bind_addr
                .unwrap_or_else(|| "127.0.0.1:0".parse().unwrap());
            Endpoint::builder(presets::Minimal)
                .secret_key(secret_key)
                .alpns(alpns)
                .bind_addr(bind)?
                .bind()
                .await?
        };

        let checkpoint_dir = cfg
            .checkpoint_dir
            .unwrap_or_else(|| cfg.storage_dir.join("checkpoints"));
        tokio::fs::create_dir_all(&checkpoint_dir).await?;
        let checkpoint_dir = std::fs::canonicalize(&checkpoint_dir)?;

        let dag_swarm = DagSwarm::new(&cfg.storage_dir).await?;
        let pipeline_bus = PipelineBus::new();
        let gossip_sth = GossipSth::new(endpoint.clone(), keypair, cfg.coordinator_pub_key);

        let router = Router::builder(endpoint.clone())
            .accept(dag_swarm::ALPN, dag_swarm.clone())
            .accept(pipeline_bus::ALPN, pipeline_bus.clone())
            .accept(gossip_sth::ALPN, gossip_sth.clone())
            .spawn();

        let peer_directory = Arc::new(RwLock::new(HashMap::new()));
        let stage_routes = Arc::new(RwLock::new(HashMap::new()));

        let mut grpc_shutdown_tx = None;
        let mut grpc_task = None;

        if let Some(uds_path) = &cfg.uds_path {
            if let Some(parent) = uds_path.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }
            if tokio::fs::try_exists(uds_path).await.unwrap_or(false) {
                let _ = tokio::fs::remove_file(uds_path).await;
            }
            let uds = UnixListener::bind(uds_path)
                .with_context(|| format!("bind Unix socket {}", uds_path.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(uds_path, std::fs::Permissions::from_mode(0o600))
                    .with_context(|| {
                        format!("set 0600 permissions on Unix socket {}", uds_path.display())
                    })?;
            }
            let incoming = UnixListenerStream::new(uds);

            let svc = MeshGrpcService {
                endpoint: endpoint.clone(),
                dag_swarm: dag_swarm.clone(),
                pipeline_bus: pipeline_bus.clone(),
                gossip_sth: gossip_sth.clone(),
                peer_directory: Arc::clone(&peer_directory),
                stage_routes: Arc::clone(&stage_routes),
                checkpoint_dir: checkpoint_dir.clone(),
            };

            let (tx, rx) = oneshot::channel::<()>();
            let handle = tokio::spawn(async move {
                let grpc_svc = MeshDaemonServiceServer::new(svc)
                    .max_decoding_message_size(32 * 1024 * 1024)
                    .max_encoding_message_size(32 * 1024 * 1024);
                let _ = tonic::transport::Server::builder()
                    .add_service(grpc_svc)
                    .serve_with_incoming_shutdown(incoming, async move {
                        let _ = rx.await;
                    })
                    .await;
            });

            info!(
                iroh_id = %endpoint.id(),
                uds = %uds_path.display(),
                "mesh-daemon listening on Unix domain socket"
            );
            grpc_shutdown_tx = Some(tx);
            grpc_task = Some(handle);
        }

        Ok(Self {
            endpoint,
            router,
            dag_swarm,
            pipeline_bus,
            gossip_sth,
            peer_directory,
            stage_routes,
            uds_path: cfg.uds_path,
            grpc_shutdown_tx,
            grpc_task,
        })
    }

    /// Returns this node's full Iroh `EndpointAddr` (public key + direct UDP socket addrs + relay URL).
    pub fn endpoint_addr(&self) -> EndpointAddr {
        self.endpoint.addr()
    }

    /// Returns this node's stringified Iroh `EndpointId`.
    pub fn iroh_id_string(&self) -> String {
        self.endpoint.id().to_string()
    }

    /// Returns the Unix-domain socket path exposed to the local Python worker.
    pub fn uds_path(&self) -> Option<&Path> {
        self.uds_path.as_deref()
    }

    /// Returns the underlying `DagSwarm` handle (for metrics & direct inspection).
    pub fn dag_swarm(&self) -> &DagSwarm {
        &self.dag_swarm
    }

    /// Returns the underlying `PipelineBus` handle.
    pub fn pipeline_bus(&self) -> &PipelineBus {
        &self.pipeline_bus
    }

    /// Returns the underlying `GossipSth` handle.
    pub fn gossip_sth(&self) -> &GossipSth {
        &self.gossip_sth
    }

    /// Registers a peer's `EndpointAddr` in both the local peer directory (for `SwarmCheckpoint`)
    /// and the `GossipSth` fanout table.
    pub async fn register_peer(&self, addr: EndpointAddr) {
        let id_str = addr.id.to_string();
        self.peer_directory
            .write()
            .await
            .insert(id_str, addr.clone());
        self.gossip_sth.add_peer(addr).await;
    }

    /// Scopes SparseLoCo delta gossip for `expert_group_id` strictly to active Tier 1/2 group members.
    pub async fn set_delta_group_peers(&self, expert_group_id: u32, peers: Vec<EndpointAddr>) {
        self.gossip_sth
            .set_delta_group_peers(expert_group_id, peers)
            .await;
    }

    /// Switches this node into lightweight STH-only gossip mode (used for Tier 3 workers).
    pub fn set_sth_only_mode(&self, enabled: bool) {
        self.gossip_sth.set_sth_only_mode(enabled);
    }

    /// Registers a Tier 2 pipeline stage peer route `(round_id, pipeline_id, stage_index) -> EndpointAddr`
    /// and authorizes that peer to send frames and abort signals for `(round_id, pipeline_id)`.
    pub async fn register_pipeline_stage(
        &self,
        round_id: u64,
        pipeline_id: u32,
        stage_index: u32,
        addr: EndpointAddr,
    ) {
        self.pipeline_bus
            .authorize_peer(round_id, pipeline_id, addr.id)
            .await;
        self.stage_routes
            .write()
            .await
            .insert((round_id, pipeline_id, stage_index), addr);
    }

    /// Shuts down the gRPC server, cleans up the Unix socket file, and closes the Iroh QUIC router.
    pub async fn shutdown(mut self) -> Result<()> {
        if let Some(tx) = self.grpc_shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.grpc_task.take() {
            let abort_handle = handle.abort_handle();
            if tokio::time::timeout(std::time::Duration::from_millis(500), handle)
                .await
                .is_err()
            {
                abort_handle.abort();
            }
        }
        if let Some(path) = &self.uds_path {
            let _ = tokio::fs::remove_file(path).await;
        }
        self.router.shutdown().await?;
        Ok(())
    }
}

#[derive(Clone)]
struct MeshGrpcService {
    endpoint: Endpoint,
    dag_swarm: DagSwarm,
    pipeline_bus: PipelineBus,
    gossip_sth: GossipSth,
    peer_directory: Arc<RwLock<HashMap<String, EndpointAddr>>>,
    stage_routes: Arc<RwLock<HashMap<(u64, u32, u32), EndpointAddr>>>,
    checkpoint_dir: PathBuf,
}

#[tonic::async_trait]
impl MeshDaemonService for MeshGrpcService {
    async fn put_checkpoint(
        &self,
        request: Request<PutCheckpointRequest>,
    ) -> Result<Response<PutCheckpointResponse>, Status> {
        let req = request.into_inner();
        let safe_path = resolve_confined_path(&self.checkpoint_dir, &req.local_path, true)
            .map_err(|e| Status::permission_denied(format!("local_path rejected: {e}")))?;
        let res = self
            .dag_swarm
            .put_file(&safe_path)
            .await
            .map_err(|e| Status::internal(format!("put_checkpoint failed: {e}")))?;
        Ok(Response::new(PutCheckpointResponse {
            blake3_root: res.blake3_root,
            total_bytes: res.total_bytes,
        }))
    }

    async fn swarm_checkpoint(
        &self,
        request: Request<SwarmCheckpointRequest>,
    ) -> Result<Response<SwarmCheckpointResponse>, Status> {
        let req = request.into_inner();
        let safe_output = resolve_confined_path(&self.checkpoint_dir, &req.output_path, false)
            .map_err(|e| Status::permission_denied(format!("output_path rejected: {e}")))?;
        let dir = self.peer_directory.read().await;
        let mut peer_addrs = Vec::new();
        for peer_id in &req.peer_iroh_ids {
            if let Some(addr) = dir.get(peer_id) {
                peer_addrs.push(addr.clone());
            }
        }
        drop(dir);

        let res = self
            .dag_swarm
            .swarm_checkpoint(
                &self.endpoint,
                &req.blake3_root,
                &peer_addrs,
                &safe_output,
                16,
            )
            .await
            .map_err(|e| Status::internal(format!("swarm_checkpoint failed: {e}")))?;

        Ok(Response::new(SwarmCheckpointResponse {
            verified: res.verified,
            total_bytes: res.total_bytes,
            output_path: safe_output.to_string_lossy().to_string(),
        }))
    }

    async fn send_pipeline_tensor(
        &self,
        request: Request<SendPipelineTensorRequest>,
    ) -> Result<Response<SendPipelineTensorResponse>, Status> {
        let frame = request
            .into_inner()
            .frame
            .ok_or_else(|| Status::invalid_argument("missing PipelineFrame"))?;
        let micro_batch_id = frame.micro_batch_id;
        let route_key = (frame.round_id, frame.pipeline_id, frame.dst_stage);

        let target = self
            .stage_routes
            .read()
            .await
            .get(&route_key)
            .cloned()
            .ok_or_else(|| {
                Status::not_found(format!("no pipeline stage route for {route_key:?}"))
            })?;

        self.pipeline_bus
            .send_frame(&self.endpoint, &target, frame)
            .await
            .map_err(|e| Status::unavailable(format!("send_pipeline_tensor failed: {e}")))?;

        Ok(Response::new(SendPipelineTensorResponse {
            ack: Some(PipelineAck {
                accepted: true,
                micro_batch_id,
            }),
        }))
    }

    type RecvPipelineTensorStream =
        Pin<Box<dyn Stream<Item = Result<RecvPipelineTensorResponse, Status>> + Send + 'static>>;

    async fn recv_pipeline_tensor(
        &self,
        request: Request<RecvPipelineTensorRequest>,
    ) -> Result<Response<Self::RecvPipelineTensorStream>, Status> {
        let req = request.into_inner();
        let rx = self.pipeline_bus.subscribe();
        let stream = BroadcastStream::new(rx).filter_map(move |item| match item {
            Ok(frame)
                if frame.round_id == req.round_id
                    && frame.pipeline_id == req.pipeline_id
                    && frame.dst_stage == req.local_stage =>
            {
                Some(Ok(RecvPipelineTensorResponse { frame: Some(frame) }))
            }
            _ => None,
        });
        Ok(Response::new(Box::pin(stream)))
    }

    async fn gossip_delta(
        &self,
        request: Request<GossipDeltaRequest>,
    ) -> Result<Response<GossipDeltaResponse>, Status> {
        let env = request
            .into_inner()
            .envelope
            .ok_or_else(|| Status::invalid_argument("missing SparseLoCoEnvelope"))?;
        let peers_contacted = self
            .gossip_sth
            .gossip_delta(env)
            .await
            .map_err(|e| Status::internal(format!("gossip_delta failed: {e}")))?;
        Ok(Response::new(GossipDeltaResponse {
            published: true,
            peers_contacted,
        }))
    }

    type SubscribeDeltasStream =
        Pin<Box<dyn Stream<Item = Result<SubscribeDeltasResponse, Status>> + Send + 'static>>;

    async fn subscribe_deltas(
        &self,
        request: Request<SubscribeDeltasRequest>,
    ) -> Result<Response<Self::SubscribeDeltasStream>, Status> {
        let req = request.into_inner();
        let rx = self.gossip_sth.subscribe_deltas();
        let stream = BroadcastStream::new(rx).filter_map(move |item| match item {
            Ok(env)
                if (req.round_id == 0 || env.round_id == req.round_id)
                    && (req.expert_group_id == 0
                        || env.expert_group_id == req.expert_group_id) =>
            {
                Some(Ok(SubscribeDeltasResponse {
                    envelope: Some(env),
                }))
            }
            _ => None,
        });
        Ok(Response::new(Box::pin(stream)))
    }

    type SubscribeEquivocationAlertsStream = Pin<
        Box<
            dyn Stream<Item = Result<SubscribeEquivocationAlertsResponse, Status>> + Send + 'static,
        >,
    >;

    async fn subscribe_equivocation_alerts(
        &self,
        _request: Request<SubscribeEquivocationAlertsRequest>,
    ) -> Result<Response<Self::SubscribeEquivocationAlertsStream>, Status> {
        let rx = self.gossip_sth.subscribe_equivocation_alerts();
        let stream = BroadcastStream::new(rx).filter_map(|item| match item {
            Ok(proof) => Some(Ok(SubscribeEquivocationAlertsResponse {
                proof: Some(proof),
            })),
            Err(_) => None,
        });
        Ok(Response::new(Box::pin(stream)))
    }
}
