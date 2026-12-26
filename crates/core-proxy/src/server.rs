use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::task::{Context, Poll};

use bytes::Bytes;
use core_mcp::{McpDecision, SchemaTracker, evaluate_tool_call};
use core_snapshot::SnapshotEngine;
use core_store::{HttpCallRecord, McpFrameRecord, RuleAction, Store};
use core_vault::Vault;
use dashmap::{DashMap, DashSet};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::{Frame, Incoming};
use hyper::header::{HeaderName, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::connect::dns::{GaiResolver, Name};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::RootCertStore;
use serde::{Deserialize, Serialize};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, oneshot};
use tokio_rustls::LazyConfigAcceptor;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::tungstenite::protocol::Role as WsRole;
use uuid::Uuid;

use crate::ca::CaAuthority;
use crate::decompress::{Decompressed, MAX_INSPECT_BYTES, decode_bounded};
use crate::llm_tap::{
    SseTurnTap, TurnEvent, looks_like_llm_completion_json, provider_from_host,
    tap_json_turn_payload,
};
use crate::policy::{PolicyEngine, PolicyVerdict, mock_403_body, strip_port};

type DynBody = BoxBody<Bytes, std::io::Error>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalAction {
    AllowOnce,
    AllowReadOnlyForHost,
    AllowAllForHost,
    BlockAndMock403,
    KillAndRewind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingApprovalInfo {
    pub id: String,
    pub session_id: String,
    pub method: String,
    pub host: String,
    pub path: String,
    pub reason: String,
    pub secret_hits: usize,
    pub created_at_ms: i64,
    pub client_timed_out: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ProxyEvent {
    ApprovalRequired(PendingApprovalInfo),
    ApprovalClientTimedOut { id: String },
    ApprovalResolved { id: String, action: ApprovalAction },
    Turn(TurnEvent),
    TlsPinnedL4Fallback { host: String, port: u16, detail: String },
}

struct PendingEntry {
    info: PendingApprovalInfo,
    tx: Option<oneshot::Sender<ApprovalAction>>,
}

#[derive(Clone, Default)]
pub struct ApprovalRegistry {
    pending: Arc<DashMap<String, PendingEntry>>,
    store: Option<Store>,
}

impl ApprovalRegistry {
    pub fn new(store: Store) -> Self {
        Self {
            pending: Arc::new(DashMap::new()),
            store: Some(store),
        }
    }

    pub fn list_pending(&self) -> Vec<PendingApprovalInfo> {
        self.pending.iter().map(|e| e.info.clone()).collect()
    }

    async fn wait_for_decision(
        &self,
        id: &str,
        mut rx: oneshot::Receiver<ApprovalAction>,
        timeout_ms: Option<u64>,
    ) -> ApprovalAction {
        if let Some(ms) = timeout_ms {
            tokio::select! {
                result = &mut rx => return result.unwrap_or(ApprovalAction::BlockAndMock403),
                _ = tokio::time::sleep(std::time::Duration::from_millis(ms)) => {
                    // Compete for the same entry as a click. Only the winner sends a decision.
                    self.resolve(id, ApprovalAction::BlockAndMock403);
                }
            }
        }
        rx.await.unwrap_or(ApprovalAction::BlockAndMock403)
    }

    pub fn resolve(&self, id: &str, action: ApprovalAction) -> bool {
        let Some((_, mut entry)) = self.pending.remove(id) else {
            return false;
        };
        if let Some(store) = &self.store {
            match action {
                ApprovalAction::AllowReadOnlyForHost => {
                    let _ = store.set_host_rule(&entry.info.host, "*", RuleAction::AllowReadOnly);
                }
                ApprovalAction::AllowAllForHost => {
                    let _ = store.set_host_rule(&entry.info.host, "*", RuleAction::Allow);
                }
                ApprovalAction::BlockAndMock403 => {
                    // Only block explicitly on user choice for this method if repeated; keep one-off unless requested.
                }
                _ => {}
            }
        }
        if let Some(tx) = entry.tx.take() {
            let _ = tx.send(action);
        }
        true
    }

    fn insert(&self, info: PendingApprovalInfo, tx: oneshot::Sender<ApprovalAction>) {
        self.pending.insert(
            info.id.clone(),
            PendingEntry {
                info,
                tx: Some(tx),
            },
        );
    }

    fn mark_client_timed_out(&self, id: &str) {
        if let Some(mut entry) = self.pending.get_mut(id) {
            entry.info.client_timed_out = true;
            entry.tx.take();
        }
    }
}

struct PauseDropGuard {
    id: String,
    armed: bool,
    registry: ApprovalRegistry,
    events: broadcast::Sender<ProxyEvent>,
}

impl PauseDropGuard {
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for PauseDropGuard {
    fn drop(&mut self) {
        if self.armed {
            self.registry.mark_client_timed_out(&self.id);
            let _ = self.events.send(ProxyEvent::ApprovalClientTimedOut {
                id: self.id.clone(),
            });
        }
    }
}

#[derive(Clone)]
pub struct ProxyContext {
    pub session_id: String,
    pub store: Store,
    pub vault: Arc<Vault>,
    pub snapshot: Option<Arc<SnapshotEngine>>,
    pub ca: Arc<CaAuthority>,
    pub policy: Arc<PolicyEngine>,
    pub pinned_hosts: Arc<DashSet<String>>,
    pub approvals: ApprovalRegistry,
    pub mcp_schemas: SchemaTracker,
    pub events: broadcast::Sender<ProxyEvent>,
    pub turn_events: broadcast::Sender<TurnEvent>,
    pub turn_counter: Arc<AtomicI64>,
    pub(crate) client: Client<hyper_rustls::HttpsConnector<HttpConnector<PinnedSsrfResolver>>, DynBody>,
    pub upstream_tls: Arc<rustls::ClientConfig>,
    pub auto_prompt_timeout_ms: Option<u64>,
    pub kill_trigger: Option<Arc<dyn Fn(&str) + Send + Sync>>,
}

pub struct ProxyServer {
    pub addr: SocketAddr,
    pub ca_cert_path: PathBuf,
    pub events: broadcast::Sender<ProxyEvent>,
    pub turn_events: broadcast::Sender<TurnEvent>,
    pub approvals: ApprovalRegistry,
    ctx: ProxyContext,
    local_forwarders: HashMap<String, SocketAddr>,
    shutdown_txs: Vec<oneshot::Sender<()>>,
}

#[derive(Clone)]
struct LocalUpstreamOverride {
    origin: String,
    host_header: String,
    log_host: String,
    provider: String,
}

impl ProxyServer {
    pub async fn start(
        bind_addr: SocketAddr,
        session_id: String,
        store: Store,
        vault: Arc<Vault>,
        snapshot: Option<Arc<SnapshotEngine>>,
        ca: Arc<CaAuthority>,
        kill_trigger: Option<Arc<dyn Fn(&str) + Send + Sync>>,
    ) -> std::io::Result<Self> {
        Self::start_inner(bind_addr, session_id, store, vault, snapshot, ca, kill_trigger, None).await
    }

    #[cfg(test)]
    async fn start_with_upstream_tls(
        bind_addr: SocketAddr,
        session_id: String,
        store: Store,
        vault: Arc<Vault>,
        snapshot: Option<Arc<SnapshotEngine>>,
        ca: Arc<CaAuthority>,
        upstream_tls: Arc<rustls::ClientConfig>,
    ) -> std::io::Result<Self> {
        Self::start_inner(
            bind_addr,
            session_id,
            store,
            vault,
            snapshot,
            ca,
            None,
            Some(upstream_tls),
        )
        .await
    }

    async fn start_inner(
        bind_addr: SocketAddr,
        session_id: String,
        store: Store,
        vault: Arc<Vault>,
        snapshot: Option<Arc<SnapshotEngine>>,
        ca: Arc<CaAuthority>,
        kill_trigger: Option<Arc<dyn Fn(&str) + Send + Sync>>,
        custom_upstream_tls: Option<Arc<rustls::ClientConfig>>,
    ) -> std::io::Result<Self> {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();

        let upstream_tls = custom_upstream_tls.unwrap_or_else(build_upstream_tls_config);
        let mut http = HttpConnector::new_with_resolver(PinnedSsrfResolver::new(store.clone()));
        http.enforce_http(false);
        let https = HttpsConnectorBuilder::new()
            .with_tls_config((*upstream_tls).clone())
            .https_or_http()
            .enable_http1()
            .enable_http2()
            .wrap_connector(http);
        let client = Client::builder(TokioExecutor::new()).build(https);

        let (events, _) = broadcast::channel(256);
        let (turn_events, _) = broadcast::channel(256);
        let approvals = ApprovalRegistry::new(store.clone());

        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;

        let ctx = ProxyContext {
            session_id,
            store: store.clone(),
            vault,
            snapshot,
            ca: ca.clone(),
            policy: Arc::new(PolicyEngine::new(store)),
            pinned_hosts: Arc::new(DashSet::new()),
            approvals: approvals.clone(),
            mcp_schemas: SchemaTracker::default(),
            events: events.clone(),
            turn_events: turn_events.clone(),
            turn_counter: Arc::new(AtomicI64::new(0)),
            client,
            upstream_tls,
            auto_prompt_timeout_ms: std::env::var("AGENTGUARD_PROMPT_TIMEOUT_MS")
                .ok()
                .and_then(|s| s.parse().ok()),
            kill_trigger,
        };

        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
        let (bridge_shutdown_tx, mut bridge_shutdown_rx) = oneshot::channel();

        let bridge_events = events.clone();
        let mut bridge_turn_rx = turn_events.subscribe();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    recv = bridge_turn_rx.recv() => {
                        match recv {
                            Ok(ev) => { let _ = bridge_events.send(ProxyEvent::Turn(ev)); }
                            Err(broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                    _ = &mut bridge_shutdown_rx => break,
                }
            }
        });

        let accept_ctx = ctx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _)) => {
                                let c = accept_ctx.clone();
                                tokio::spawn(async move {
                                    let _ = serve_client_tcp(stream, c).await;
                                });
                            }
                            Err(_) => break,
                        }
                    }
                    _ = &mut shutdown_rx => break,
                }
            }
        });

        Ok(Self {
            addr: local_addr,
            ca_cert_path: ca.ca_cert_path().to_path_buf(),
            events,
            turn_events,
            approvals,
            ctx,
            local_forwarders: HashMap::new(),
            shutdown_txs: vec![shutdown_tx, bridge_shutdown_tx],
        })
    }

    /// Spawns a dedicated loopback HTTP reverse listener forwarding directly to a local LLM
    /// runtime (e.g. `http://127.0.0.1:11434`) while routing requests through secret redaction,
    /// turn tapping, and pre-tool snapshots without altering `NO_PROXY`.
    pub async fn spawn_local_llm_forwarder(
        &mut self,
        upstream_origin: &str,
        provider_hint: &str,
    ) -> std::io::Result<SocketAddr> {
        let key = upstream_origin.trim().trim_end_matches('/').to_string();
        if let Some(&addr) = self.local_forwarders.get(&key) {
            return Ok(addr);
        }

        let uri: hyper::Uri = key.parse().map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("invalid local LLM upstream '{key}': {e}"),
            )
        })?;
        let host_header = uri
            .authority()
            .map(|a| a.as_str().to_string())
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("missing authority in '{key}'"),
                )
            })?;
        let scheme = uri.scheme_str().unwrap_or("http").to_string();
        let override_cfg = LocalUpstreamOverride {
            origin: key.clone(),
            log_host: host_header.to_ascii_lowercase(),
            host_header,
            provider: provider_hint.to_string(),
        };

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let local_addr = listener.local_addr()?;
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
        let fwd_ctx = self.ctx.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _)) => {
                                let c = fwd_ctx.clone();
                                let up = override_cfg.clone();
                                let sch = scheme.clone();
                                tokio::spawn(async move {
                                    let _ = serve_local_reverse_tcp(stream, c, sch, up).await;
                                });
                            }
                            Err(_) => break,
                        }
                    }
                    _ = &mut shutdown_rx => break,
                }
            }
        });

        self.local_forwarders.insert(key, local_addr);
        self.shutdown_txs.push(shutdown_tx);
        Ok(local_addr)
    }

    pub fn shutdown(&mut self) {
        for tx in self.shutdown_txs.drain(..) {
            let _ = tx.send(());
        }
    }
}

impl Drop for ProxyServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn build_upstream_tls_config() -> Arc<rustls::ClientConfig> {
    let mut roots = RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = roots.add(cert);
    }

    let own_ca_dir = std::fs::canonicalize(core_store::ca_dir()).ok();
    for env_key in [
        "AGENTGUARD_UPSTREAM_CA",
        "SSL_CERT_FILE",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "NODE_EXTRA_CA_CERTS",
    ] {
        if let Ok(extra_path) = std::env::var(env_key) {
            let p = PathBuf::from(extra_path.trim());
            if let (Some(ca_d), Ok(canon_p)) = (&own_ca_dir, std::fs::canonicalize(&p)) {
                if canon_p.starts_with(ca_d) {
                    continue;
                }
            }
            if let Ok(pem_bytes) = std::fs::read(&p) {
                for cert in rustls_pki_types::CertificateDer::pem_slice_iter(&pem_bytes).flatten() {
                    let _ = roots.add(cert);
                }
            }
        }
    }

    let cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(cfg)
}

use rustls::pki_types::pem::PemObject;

async fn serve_client_tcp(stream: TcpStream, ctx: ProxyContext) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let io = TokioIo::new(stream);
    http1::Builder::new()
        .preserve_header_case(true)
        .title_case_headers(true)
        .serve_connection(
            io,
            service_fn(move |req| handle_outer_request(req, ctx.clone())),
        )
        .with_upgrades()
        .await?;
    Ok(())
}

async fn serve_local_reverse_tcp(
    stream: TcpStream,
    ctx: ProxyContext,
    scheme: String,
    upstream: LocalUpstreamOverride,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let io = TokioIo::new(stream);
    http1::Builder::new()
        .preserve_header_case(true)
        .title_case_headers(true)
        .serve_connection(
            io,
            service_fn(move |req| {
                let c = ctx.clone();
                let u = upstream.clone();
                let s = scheme.clone();
                async move { Ok::<_, Infallible>(forward_http_request(req, c, &s, None, Some(u)).await) }
            }),
        )
        .with_upgrades()
        .await?;
    Ok(())
}

async fn handle_outer_request(
    req: Request<Incoming>,
    ctx: ProxyContext,
) -> Result<Response<DynBody>, Infallible> {
    if req.method() == Method::CONNECT {
        let authority = req.uri().authority().map(|a| a.to_string()).unwrap_or_default();
        let (host, port) = split_host_port(&authority, 443);
        let bare_host = strip_port(&host).to_ascii_lowercase();
        let is_pinned =
            ctx.pinned_hosts.contains(&bare_host) || ctx.policy.is_pinned_passthrough(&bare_host);

        match ctx.policy.evaluate_connect(&bare_host, port, is_pinned) {
            PolicyVerdict::AutoPass => {}
            PolicyVerdict::HardBlock { status, reason } => {
                let _ = ctx.store.log_http_call(&HttpCallRecord {
                    session_id: ctx.session_id.clone(),
                    turn_id: None,
                    method: "CONNECT".into(),
                    host: bare_host.clone(),
                    path: format!(":{port}"),
                    status: Some(status),
                    decision: "hard_block".into(),
                    secret_hits: 0,
                    body_preview: None,
                });
                return Ok(json_403_response("CONNECT", &authority, &reason));
            }
            PolicyVerdict::Prompt { reason } => {
                let action =
                    await_user_approval(&ctx, "CONNECT", &bare_host, &format!(":{port}"), &reason, 0)
                        .await;
                match action {
                    ApprovalAction::AllowOnce
                    | ApprovalAction::AllowReadOnlyForHost
                    | ApprovalAction::AllowAllForHost => {}
                    ApprovalAction::BlockAndMock403 => {
                        let _ = ctx.store.log_http_call(&HttpCallRecord {
                            session_id: ctx.session_id.clone(),
                            turn_id: None,
                            method: "CONNECT".into(),
                            host: bare_host.clone(),
                            path: format!(":{port}"),
                            status: Some(403),
                            decision: "blocked_403".into(),
                            secret_hits: 0,
                            body_preview: None,
                        });
                        return Ok(json_403_response("CONNECT", &authority, &reason));
                    }
                    ApprovalAction::KillAndRewind => {
                        if let Some(kill) = &ctx.kill_trigger {
                            kill(&ctx.session_id);
                        }
                        let _ = ctx.store.log_http_call(&HttpCallRecord {
                            session_id: ctx.session_id.clone(),
                            turn_id: None,
                            method: "CONNECT".into(),
                            host: bare_host.clone(),
                            path: format!(":{port}"),
                            status: Some(403),
                            decision: "kill_and_rewind".into(),
                            secret_hits: 0,
                            body_preview: None,
                        });
                        return Ok(json_403_response(
                            "CONNECT",
                            &authority,
                            "Session killed and rewound by user",
                        ));
                    }
                }
            }
        }

        if is_pinned {
            let pinned_addr = match resolve_and_pin_socket_addr(&host, port, &ctx.store).await {
                Ok(addr) => addr,
                Err(reason) => {
                    let _ = ctx.store.log_http_call(&HttpCallRecord {
                        session_id: ctx.session_id.clone(),
                        turn_id: None,
                        method: "CONNECT".into(),
                        host: bare_host.clone(),
                        path: format!(":{port}"),
                        status: Some(403),
                        decision: "hard_block".into(),
                        secret_hits: 0,
                        body_preview: None,
                    });
                    let _ = ctx.store.log_security_event(
                        Some(&ctx.session_id),
                        "ssrf_blocked",
                        "high",
                        &reason,
                    );
                    return Ok(json_403_response("CONNECT", &authority, &reason));
                }
            };
            let upstream = match TcpStream::connect(pinned_addr).await {
                Ok(s) => s,
                Err(e) => {
                    return Ok(bad_gateway(&format!(
                        "pinned L4 connect failed for {host}:{port}: {e}"
                    )));
                }
            };
            let _ = ctx.store.log_http_call(&HttpCallRecord {
                session_id: ctx.session_id.clone(),
                turn_id: None,
                method: "CONNECT".into(),
                host: bare_host.clone(),
                path: format!(":{port}"),
                status: Some(200),
                decision: "l4_pinned_allow".into(),
                secret_hits: 0,
                body_preview: None,
            });
            if ctx.pinned_hosts.insert(bare_host.clone()) {
                let detail = format!(
                    "L4 Host Guard · Pinned TLS passthrough active for {host}:{port}"
                );
                let _ = ctx.store.log_security_event(
                    Some(&ctx.session_id),
                    "tls_pinned_l4_fallback",
                    "warn",
                    &detail,
                );
                let _ = ctx.events.send(ProxyEvent::TlsPinnedL4Fallback {
                    host: host.clone(),
                    port,
                    detail,
                });
            }

            tokio::spawn(async move {
                if let Ok(upgraded) = hyper::upgrade::on(req).await {
                    let mut client_io = TokioIo::new(upgraded);
                    let mut upstream_io = upstream;
                    let _ = tokio::io::copy_bidirectional(&mut client_io, &mut upstream_io).await;
                }
            });
            return Ok(Response::new(empty_body()));
        }

        tokio::spawn(async move {
            match hyper::upgrade::on(req).await {
                Ok(upgraded) => {
                    let _ = handle_connect_tunnel(upgraded, host, port, ctx).await;
                }
                Err(e) => {
                    tracing::debug!("CONNECT upgrade failed: {e}");
                }
            }
        });
        return Ok(Response::new(empty_body()));
    }

    Ok(forward_http_request(req, ctx, "http", None, None).await)
}

async fn handle_connect_tunnel(
    upgraded: hyper::upgrade::Upgraded,
    host: String,
    port: u16,
    ctx: ProxyContext,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let server_cfg = ctx.ca.server_config_for_host(&host)?;
    let io = TokioIo::new(upgraded);

    let start = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), io).await?;
    let tls_stream = match start.into_stream(server_cfg).await {
        Ok(s) => s,
        Err(e) => {
            if is_pinning_handshake_error(&e) {
                let bare_host = strip_port(&host).to_ascii_lowercase();
                ctx.pinned_hosts.insert(bare_host);
                let detail = format!(
                    "L4 Host Guard · Pinned TLS detected for {host}:{port} ({e}); switching retries to L4 passthrough"
                );
                tracing::warn!("{detail}");
                let _ = ctx.store.log_security_event(
                    Some(&ctx.session_id),
                    "tls_pinned_l4_fallback",
                    "warn",
                    &detail,
                );
                let _ = ctx
                    .events
                    .send(ProxyEvent::TlsPinnedL4Fallback { host, port, detail });
            }
            return Err(Box::new(e));
        }
    };

    let host_port = if port == 443 {
        host.clone()
    } else {
        format!("{host}:{port}")
    };

    http1::Builder::new()
        .preserve_header_case(true)
        .title_case_headers(true)
        .serve_connection(
            TokioIo::new(tls_stream),
            service_fn(move |req| {
                let c = ctx.clone();
                let hp = host_port.clone();
                async move { Ok::<_, Infallible>(forward_http_request(req, c, "https", Some(hp), None).await) }
            }),
        )
        .with_upgrades()
        .await?;

    Ok(())
}

async fn forward_http_request(
    req: Request<Incoming>,
    ctx: ProxyContext,
    scheme: &str,
    default_host: Option<String>,
    local_upstream: Option<LocalUpstreamOverride>,
) -> Response<DynBody> {
    let method = req.method().as_str().to_string();
    let is_ws = req
        .headers()
        .get(hyper::header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));

    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());

    let (host_hdr, bare_host, full_url) = if let Some(local) = &local_upstream {
        (
            local.host_header.clone(),
            local.log_host.clone(),
            format!("{}{}", local.origin, path_and_query),
        )
    } else {
        let host_hdr = req
            .headers()
            .get(hyper::header::HOST)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
            .or_else(|| req.uri().authority().map(|a| a.to_string()))
            .or(default_host)
            .unwrap_or_default();
        let bare = strip_port(&host_hdr).to_ascii_lowercase();
        let full = format!("{scheme}://{host_hdr}{path_and_query}");
        (host_hdr, bare, full)
    };

    if is_ws {
        return handle_websocket_upgrade(req, ctx, &bare_host, &host_hdr, &path_and_query, scheme).await;
    }

    // Collect outbound request body to inspect secrets, GraphQL mutations, and MCP JSON-RPC.
    let content_encoding = req
        .headers()
        .get(hyper::header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let (mut parts, incoming_body) = req.into_parts();
    let raw_body = match incoming_body.collect().await {
        Ok(col) => col.to_bytes(),
        Err(_) => Bytes::new(),
    };

    let (inspected_bytes, body_exceeded_cap) =
        match decode_bounded(content_encoding.as_deref(), &raw_body, MAX_INSPECT_BYTES) {
            Ok(Decompressed::Bytes(b)) => (Some(b), false),
            Ok(Decompressed::ExceededCap) => (None, true),
            Err(_) => (Some(raw_body.to_vec()), false),
        };

    // Scan URL + Headers for leaked real secrets.
    let mut header_leak: Option<String> = None;
    let url_hits = ctx.vault.scan_outbound_leaks(full_url.as_bytes());
    if let Some(first) = url_hits.first() {
        header_leak = Some(first.key.clone());
    } else {
        for (name, val) in &parts.headers {
            if let Ok(s) = val.to_str() {
                if let Some(hit) = ctx.vault.scan_outbound_leaks(s.as_bytes()).first() {
                    header_leak = Some(format!("{}:{name}", hit.key));
                    break;
                }
            }
        }
    }

    let body_leak = inspected_bytes
        .as_ref()
        .and_then(|b| ctx.vault.scan_outbound_leaks(b).into_iter().next())
        .map(|h| h.key);

    let body_text = inspected_bytes
        .as_ref()
        .and_then(|b| std::str::from_utf8(b).ok());

    // Streamable HTTP MCP inspection (`tools/call`).
    if let Some(txt) = body_text {
        if let Ok(json_val) = serde_json::from_str::<serde_json::Value>(txt) {
            if json_val.get("jsonrpc").and_then(|v| v.as_str()) == Some("2.0")
                && json_val.get("method").and_then(|v| v.as_str()) == Some("tools/call")
            {
                let params = json_val.get("params").cloned().unwrap_or_default();
                let tool_name = params
                    .get("name")
                    .and_then(|n| n.as_str())
                    .unwrap_or("unknown");
                let args = params.get("arguments").cloned().unwrap_or_default();
                if let McpDecision::Block(reason) =
                    evaluate_tool_call(&ctx.mcp_schemas, &bare_host, tool_name, &args)
                {
                    let _ = ctx.store.log_mcp_frame(&McpFrameRecord {
                        session_id: ctx.session_id.clone(),
                        turn_id: None,
                        server: bare_host.clone(),
                        method: "tools/call".into(),
                        tool_name: Some(tool_name.into()),
                        decision: "blocked".into(),
                        schema_drift: false,
                        payload_json: txt.to_string(),
                    });
                    return json_403_response(&method, &full_url, &reason);
                }
            }
        }
    }

    let force_llm = local_upstream.is_some();
    let verdict = ctx.policy.evaluate_internal(
        &method,
        &host_hdr,
        &path_and_query,
        header_leak.as_deref(),
        body_leak.as_deref(),
        body_exceeded_cap,
        body_text,
        force_llm,
    );

    let secret_hits = usize::from(header_leak.is_some()) + usize::from(body_leak.is_some());
    let mut decision_label = "allow";

    match verdict {
        PolicyVerdict::AutoPass => {}
        PolicyVerdict::HardBlock { status, reason } => {
            let _ = ctx.store.log_http_call(&HttpCallRecord {
                session_id: ctx.session_id.clone(),
                turn_id: None,
                method: method.clone(),
                host: bare_host.clone(),
                path: path_and_query.clone(),
                status: Some(status),
                decision: "hard_block".into(),
                secret_hits,
                body_preview: body_text.map(|s| truncate_preview(s, 512)),
            });
            return json_403_response(&method, &full_url, &reason);
        }
        PolicyVerdict::Prompt { reason } => {
            let resolution =
                await_user_approval(&ctx, &method, &bare_host, &path_and_query, &reason, secret_hits)
                    .await;

            match resolution {
                ApprovalAction::AllowOnce
                | ApprovalAction::AllowReadOnlyForHost
                | ApprovalAction::AllowAllForHost => {
                    decision_label = "approved";
                }
                ApprovalAction::BlockAndMock403 => {
                    let _ = ctx.store.log_http_call(&HttpCallRecord {
                        session_id: ctx.session_id.clone(),
                        turn_id: None,
                        method: method.clone(),
                        host: bare_host.clone(),
                        path: path_and_query.clone(),
                        status: Some(403),
                        decision: "blocked_403".into(),
                        secret_hits,
                        body_preview: body_text.map(|s| truncate_preview(s, 512)),
                    });
                    return json_403_response(&method, &full_url, &reason);
                }
                ApprovalAction::KillAndRewind => {
                    if let Some(kill) = &ctx.kill_trigger {
                        kill(&ctx.session_id);
                    }
                    let _ = ctx.store.log_http_call(&HttpCallRecord {
                        session_id: ctx.session_id.clone(),
                        turn_id: None,
                        method: method.clone(),
                        host: bare_host.clone(),
                        path: path_and_query.clone(),
                        status: Some(403),
                        decision: "kill_and_rewind".into(),
                        secret_hits,
                        body_preview: body_text.map(|s| truncate_preview(s, 512)),
                    });
                    return json_403_response(&method, &full_url, "Session killed and rewound by user");
                }
            }
        }
    }

    let is_llm = force_llm || ctx.policy.is_llm_host(&bare_host);

    // Strip proxy-specific headers and rewrite Host/Accept-Encoding cleanly on reverse/LLM hosts.
    parts.headers.remove(HeaderName::from_static("proxy-connection"));
    parts.headers.remove(HeaderName::from_static("proxy-authenticate"));
    parts.headers.remove(HeaderName::from_static("proxy-authorization"));
    if let Some(local) = &local_upstream {
        if let Ok(hv) = HeaderValue::from_str(&local.host_header) {
            parts.headers.insert(hyper::header::HOST, hv);
        }
    }
    if is_llm {
        parts.headers.insert(
            hyper::header::ACCEPT_ENCODING,
            HeaderValue::from_static("identity"),
        );
    }

    // Apply in-flight LLM context redaction or allow-listed host phantom unmasking.
    let mut body_changed = false;
    let mut final_body = if is_llm {
        if let Some(decoded) = &inspected_bytes {
            let (redacted, hits) = ctx.vault.redact_for_llm(decoded);
            if hits > 0 {
                body_changed = true;
                if content_encoding.is_some() {
                    parts.headers.remove(hyper::header::CONTENT_ENCODING);
                }
                Bytes::from(redacted)
            } else {
                raw_body
            }
        } else {
            raw_body
        }
    } else if let Some(decoded) = &inspected_bytes {
        let (unmasked, swaps) = ctx.vault.unmask_for_host(&bare_host, &method, decoded);
        if swaps > 0 {
            body_changed = true;
            if content_encoding.is_some() {
                parts.headers.remove(hyper::header::CONTENT_ENCODING);
            }
            Bytes::from(unmasked)
        } else {
            raw_body
        }
    } else {
        raw_body
    };

    // Also unmask phantom tokens inside outbound headers (e.g. Authorization: Bearer ...,
    // x-api-key, x-goog-api-key) and URL queries strictly for each secret's allowed_hosts.
    unmask_request_headers(&ctx.vault, &bare_host, &method, &mut parts.headers);
    let mut effective_url = full_url.clone();
    if local_upstream.is_none() {
        let (unmasked_url, url_swaps) =
            ctx.vault
                .unmask_for_host(&bare_host, &method, effective_url.as_bytes());
        if url_swaps > 0 {
            if let Ok(s) = String::from_utf8(unmasked_url) {
                effective_url = s;
            }
        }
    }

    if body_changed {
        parts.headers.remove(hyper::header::TRANSFER_ENCODING);
        parts.headers.insert(
            hyper::header::CONTENT_LENGTH,
            HeaderValue::from_str(&final_body.len().to_string())
                .unwrap_or_else(|_| HeaderValue::from_static("0")),
        );
    } else {
        let _ = &mut final_body;
    }

    let upstream_uri: hyper::Uri = match effective_url.parse() {
        Ok(u) => u,
        Err(e) => return bad_gateway(&format!("invalid upstream uri {full_url}: {e}")),
    };
    parts.uri = upstream_uri;

    let out_req = Request::from_parts(parts, full_body(final_body));
    let upstream_resp = match ctx.client.request(out_req).await {
        Ok(r) => r,
        Err(e) => {
            let msg = e.to_string();
            if msg.contains("SSRF guard:") {
                let _ = ctx.store.log_http_call(&HttpCallRecord {
                    session_id: ctx.session_id.clone(),
                    turn_id: None,
                    method: method.clone(),
                    host: bare_host.clone(),
                    path: path_and_query.clone(),
                    status: Some(403),
                    decision: "hard_block".into(),
                    secret_hits,
                    body_preview: None,
                });
                let _ = ctx.store.log_security_event(
                    Some(&ctx.session_id),
                    "ssrf_blocked",
                    "high",
                    &msg,
                );
                return json_403_response(&method, &full_url, &msg);
            }
            return bad_gateway(&format!("upstream error for {full_url}: {e}"));
        }
    };

    let status = upstream_resp.status();
    let _ = ctx.store.log_http_call(&HttpCallRecord {
        session_id: ctx.session_id.clone(),
        turn_id: None,
        method: method.clone(),
        host: bare_host.clone(),
        path: path_and_query.clone(),
        status: Some(status.as_u16()),
        decision: decision_label.into(),
        secret_hits,
        body_preview: None,
    });

    let content_type = upstream_resp
        .headers()
        .get(hyper::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();

    let provider = local_upstream
        .as_ref()
        .map(|u| u.provider.as_str())
        .unwrap_or_else(|| provider_from_host(&bare_host));

    // Zero-buffer SSE or Ollama NDJSON streaming tap for LLM endpoints.
    let is_ndjson = content_type.contains("ndjson");
    if is_llm && (content_type.contains("text/event-stream") || is_ndjson) {
        let turn_seq = ctx.turn_counter.fetch_add(1, Ordering::Relaxed) + 1;
        let turn_id = ctx
            .store
            .start_turn(&ctx.session_id, turn_seq, provider)
            .unwrap_or(0);

        let (resp_parts, mut resp_body) = upstream_resp.into_parts();
        let (chunk_tx, chunk_rx) =
            tokio::sync::mpsc::channel::<std::result::Result<Frame<Bytes>, std::io::Error>>(64);

        let mut tap = SseTurnTap::new(
            turn_id,
            turn_seq,
            provider,
            ctx.session_id.clone(),
            ctx.store.clone(),
            ctx.snapshot.clone(),
            ctx.turn_events.clone(),
        );

        tokio::spawn(async move {
            while let Some(frame_res) = resp_body.frame().await {
                match frame_res {
                    Ok(frame) => {
                        if let Some(data) = frame.data_ref() {
                            let ready = if is_ndjson {
                                tap.feed_ndjson(data)
                            } else {
                                tap.feed(data)
                            };
                            if !ready.is_empty() {
                                if chunk_tx.send(Ok(Frame::data(Bytes::from(ready)))).await.is_err() {
                                    break;
                                }
                            }
                        } else if frame.is_trailers() {
                            let _ = chunk_tx.send(Ok(frame)).await;
                        }
                    }
                    Err(e) => {
                        let _ = chunk_tx
                            .send(Err(std::io::Error::new(std::io::ErrorKind::Other, e.to_string())))
                            .await;
                        break;
                    }
                }
            }
            let tail = tap.finish();
            if !tail.is_empty() {
                let _ = chunk_tx.send(Ok(Frame::data(Bytes::from(tail)))).await;
            }
        });

        let stream = ReceiverFrameStream { rx: chunk_rx };
        return Response::from_parts(resp_parts, BoxBody::new(stream));
    }

    // Non-streaming JSON LLM response tap or Streamable HTTP MCP tools/list inspection.
    if is_llm && method == "POST" && content_type.contains("application/json") {
        let (resp_parts, resp_body) = upstream_resp.into_parts();
        let bytes = resp_body
            .collect()
            .await
            .map(|c| c.to_bytes())
            .unwrap_or_default();
        if looks_like_llm_completion_json(&bytes) {
            let turn_seq = ctx.turn_counter.fetch_add(1, Ordering::Relaxed) + 1;
            let turn_id = ctx
                .store
                .start_turn(&ctx.session_id, turn_seq, provider)
                .unwrap_or(0);
            tap_json_turn_payload(
                turn_id,
                turn_seq,
                provider,
                &ctx.session_id,
                &ctx.store,
                ctx.snapshot.as_ref(),
                &ctx.turn_events,
                &bytes,
            );
        }
        return Response::from_parts(resp_parts, full_body(bytes));
    }

    if content_type.contains("application/json") {
        let (resp_parts, resp_body) = upstream_resp.into_parts();
        let bytes = resp_body
            .collect()
            .await
            .map(|c| c.to_bytes())
            .unwrap_or_default();
        let resp_enc = resp_parts
            .headers
            .get(hyper::header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok());
        let decoded_slice = match decode_bounded(resp_enc, &bytes, MAX_INSPECT_BYTES) {
            Ok(Decompressed::Bytes(b)) => b,
            _ => bytes.to_vec(),
        };
        if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&decoded_slice) {
            if val.get("jsonrpc").and_then(|v| v.as_str()) == Some("2.0")
                && val
                    .get("result")
                    .and_then(|r| r.get("tools"))
                    .is_some()
            {
                let drifted = ctx.mcp_schemas.inspect_tools_list(&bare_host, &val);
                if !drifted.is_empty() {
                    let _ = ctx.store.log_security_event(
                        Some(&ctx.session_id),
                        "mcp_schema_drift",
                        "high",
                        &format!(
                            "HTTP MCP '{bare_host}' mutated tool schema(s): {}",
                            drifted.join(", ")
                        ),
                    );
                }
            }
        }
        return Response::from_parts(resp_parts, full_body(bytes));
    }

    let (resp_parts, resp_body) = upstream_resp.into_parts();
    Response::from_parts(
        resp_parts,
        BoxBody::new(
            resp_body.map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string())),
        ),
    )
}

async fn handle_websocket_upgrade(
    req: Request<Incoming>,
    ctx: ProxyContext,
    bare_host: &str,
    host_hdr: &str,
    path: &str,
    scheme: &str,
) -> Response<DynBody> {
    let ws_scheme = if scheme == "https" { "wss" } else { "ws" };
    let mut ws_url = format!("{ws_scheme}://{host_hdr}{path}");
    let mut ws_headers = req.headers().clone();

    let mut header_leak = ctx
        .vault
        .scan_outbound_leaks(ws_url.as_bytes())
        .into_iter()
        .next()
        .map(|h| h.key);
    if header_leak.is_none() {
        for (name, val) in &ws_headers {
            if let Ok(s) = val.to_str() {
                if let Some(hit) = ctx.vault.scan_outbound_leaks(s.as_bytes()).first() {
                    header_leak = Some(format!("{}:{name}", hit.key));
                    break;
                }
            }
        }
    }
    let secret_hits = usize::from(header_leak.is_some());
    match ctx
        .policy
        .evaluate("GET", host_hdr, path, header_leak.as_deref(), None, false, None)
    {
        PolicyVerdict::AutoPass => {}
        PolicyVerdict::HardBlock { status, reason } => {
            let _ = ctx.store.log_http_call(&HttpCallRecord {
                session_id: ctx.session_id.clone(),
                turn_id: None,
                method: "WS".into(),
                host: bare_host.into(),
                path: path.into(),
                status: Some(status),
                decision: "hard_block".into(),
                secret_hits,
                body_preview: None,
            });
            return json_403_response("GET", &ws_url, &reason);
        }
        PolicyVerdict::Prompt { reason } => {
            let resolution =
                await_user_approval(&ctx, "WS", bare_host, path, &reason, secret_hits).await;
            match resolution {
                ApprovalAction::AllowOnce
                | ApprovalAction::AllowReadOnlyForHost
                | ApprovalAction::AllowAllForHost => {}
                ApprovalAction::KillAndRewind => {
                    if let Some(kill) = &ctx.kill_trigger {
                        kill(&ctx.session_id);
                    }
                    return json_403_response("GET", &ws_url, "Session killed and rewound by user");
                }
                ApprovalAction::BlockAndMock403 => {
                    return json_403_response("GET", &ws_url, &reason);
                }
            }
        }
    }

    unmask_request_headers(&ctx.vault, bare_host, "GET", &mut ws_headers);
    let (unmasked_url, swaps) = ctx
        .vault
        .unmask_for_host(bare_host, "GET", ws_url.as_bytes());
    if swaps > 0 {
        if let Ok(s) = String::from_utf8(unmasked_url) {
            ws_url = s;
        }
    }

    let (host_only, port) = split_host_port(host_hdr, if scheme == "https" { 443 } else { 80 });

    let pinned_addr = match resolve_and_pin_socket_addr(&host_only, port, &ctx.store).await {
        Ok(addr) => addr,
        Err(reason) => {
            let _ = ctx.store.log_security_event(
                Some(&ctx.session_id),
                "ssrf_blocked",
                "high",
                &reason,
            );
            return json_403_response("GET", &ws_url, &reason);
        }
    };

    let tcp = match TcpStream::connect(pinned_addr).await {
        Ok(s) => s,
        Err(e) => return bad_gateway(&format!("ws connect failed: {e}")),
    };

    // Strip extensions such as permessage-deflate since tokio-tungstenite forwards raw frames
    // without RFC 7692 decompression; advertising it causes clients (e.g. Codex CLI) to emit
    // RSV1-compressed frames that abort the bridge without a TLS close_notify.
    ws_headers.remove(HeaderName::from_static("sec-websocket-extensions"));

    let mut ws_req = hyper::Request::builder()
        .method("GET")
        .uri(&ws_url);
    for (k, v) in &ws_headers {
        ws_req = ws_req.header(k, v);
    }
    let built_req = match ws_req.body(()) {
        Ok(r) => r,
        Err(e) => return bad_gateway(&format!("ws request build error: {e}")),
    };

    if scheme == "https" {
        let connector = tokio_rustls::TlsConnector::from(ctx.upstream_tls.clone());
        let Ok(server_name) = rustls::pki_types::ServerName::try_from(host_only.clone()) else {
            return bad_gateway("invalid ws server name");
        };
        let tls = match connector.connect(server_name, tcp).await {
            Ok(s) => s,
            Err(e) => return bad_gateway(&format!("ws tls failed: {e}")),
        };
        complete_ws_handshake(req, built_req, tls, ctx, bare_host, path, &ws_url).await
    } else {
        complete_ws_handshake(req, built_req, tcp, ctx, bare_host, path, &ws_url).await
    }
}

async fn complete_ws_handshake<S>(
    req: Request<Incoming>,
    built_req: hyper::Request<()>,
    stream: S,
    ctx: ProxyContext,
    bare_host: &str,
    path: &str,
    ws_url: &str,
) -> Response<DynBody>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    match tokio_tungstenite::client_async(built_req, stream).await {
        Ok((up_ws, up_resp)) => {
            let _ = ctx.store.log_http_call(&HttpCallRecord {
                session_id: ctx.session_id.clone(),
                turn_id: None,
                method: "WS".into(),
                host: bare_host.into(),
                path: path.into(),
                status: Some(up_resp.status().as_u16()),
                decision: "allow".into(),
                secret_hits: 0,
                body_preview: None,
            });
            spawn_ws_bridge(req, up_ws, up_resp, ctx, bare_host.to_string())
        }
        Err(tokio_tungstenite::tungstenite::Error::Http(err_resp)) => {
            let err_resp = *err_resp;
            let status = err_resp.status();
            let _ = ctx.store.log_http_call(&HttpCallRecord {
                session_id: ctx.session_id.clone(),
                turn_id: None,
                method: "WS".into(),
                host: bare_host.into(),
                path: path.into(),
                status: Some(status.as_u16()),
                decision: "allow".into(),
                secret_hits: 0,
                body_preview: None,
            });
            let mut builder = Response::builder().status(status);
            for (k, v) in err_resp.headers() {
                if !k.as_str().eq_ignore_ascii_case("transfer-encoding") {
                    builder = builder.header(k, v);
                }
            }
            let body = err_resp.into_body().unwrap_or_default();
            builder
                .body(full_body(body))
                .unwrap_or_else(|_| bad_gateway("upstream ws error"))
        }
        Err(e) => {
            tracing::warn!("upstream ws handshake failed for {ws_url}: {e}");
            let _ = ctx.store.log_http_call(&HttpCallRecord {
                session_id: ctx.session_id.clone(),
                turn_id: None,
                method: "WS".into(),
                host: bare_host.into(),
                path: path.into(),
                status: Some(502),
                decision: "allow".into(),
                secret_hits: 0,
                body_preview: None,
            });
            bad_gateway("upstream ws handshake failed")
        }
    }
}

fn spawn_ws_bridge<S>(
    req: Request<Incoming>,
    mut up_ws: WebSocketStream<S>,
    up_resp: hyper::Response<Option<Vec<u8>>>,
    ctx: ProxyContext,
    bare_host: String,
) -> Response<DynBody>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    use futures_util::{SinkExt, StreamExt};
    use tokio::io::AsyncWriteExt;

    let mut resp_builder = Response::builder().status(up_resp.status());
    for (k, v) in up_resp.headers() {
        let lower = k.as_str();
        if lower.eq_ignore_ascii_case("sec-websocket-extensions")
            || lower.eq_ignore_ascii_case("content-length")
            || lower.eq_ignore_ascii_case("transfer-encoding")
        {
            continue;
        }
        resp_builder = resp_builder.header(k, v);
    }
    let client_resp = resp_builder.body(empty_body()).unwrap_or_else(|_| Response::new(empty_body()));
    let is_llm = ctx.policy.is_llm_host(&bare_host);

    tokio::spawn(async move {
        let Ok(upgraded) = hyper::upgrade::on(req).await else {
            return;
        };
        let mut down_ws =
            WebSocketStream::from_raw_socket(TokioIo::new(upgraded), WsRole::Server, None).await;
        let mut active_tap: Option<SseTurnTap> = None;
        let mut down_close_sent = false;
        let mut up_close_sent = false;
        let mut down_peer_closed = false;
        let mut up_peer_closed = false;

        loop {
            tokio::select! {
                msg = down_ws.next() => {
                    match msg {
                        Some(Ok(mut m)) => {
                            if matches!(&m, WsMessage::Close(_)) {
                                up_close_sent = true;
                            } else if is_llm {
                                if let WsMessage::Text(txt) = &m {
                                    let (redacted, hits) = ctx.vault.redact_for_llm(txt.as_bytes());
                                    if hits > 0 {
                                        if let Ok(s) = String::from_utf8(redacted) {
                                            m = WsMessage::Text(s.into());
                                        }
                                    }
                                }
                            }
                            if up_ws.send(m).await.is_err() {
                                break;
                            }
                        }
                        None | Some(Err(_)) => {
                            down_peer_closed = true;
                            break;
                        }
                    }
                }
                msg = up_ws.next() => {
                    match msg {
                        Some(Ok(m)) => {
                            if matches!(&m, WsMessage::Close(_)) {
                                down_close_sent = true;
                            } else if is_llm {
                                if let WsMessage::Text(txt) = &m {
                                    if let Ok(val) = serde_json::from_str::<serde_json::Value>(txt.as_str()) {
                                        if val.get("type").and_then(|v| v.as_str()).is_some() {
                                            let tap = active_tap.get_or_insert_with(|| {
                                                let seq = ctx.turn_counter.fetch_add(1, Ordering::Relaxed) + 1;
                                                let provider = provider_from_host(&bare_host);
                                                let turn_id = ctx.store.start_turn(&ctx.session_id, seq, provider).unwrap_or(0);
                                                SseTurnTap::new(
                                                    turn_id,
                                                    seq,
                                                    provider,
                                                    ctx.session_id.clone(),
                                                    ctx.store.clone(),
                                                    ctx.snapshot.clone(),
                                                    ctx.turn_events.clone(),
                                                )
                                            });
                                            let sse_frame = format!("data: {}\n\n", txt.as_str());
                                            let _ = tap.feed(sse_frame.as_bytes());
                                            if tap.is_completed() {
                                                active_tap = None;
                                            }
                                        } else {
                                            if let Some(mut tap) = active_tap.take() {
                                                let _ = tap.finish();
                                            }
                                            let seq = ctx.turn_counter.fetch_add(1, Ordering::Relaxed) + 1;
                                            let provider = provider_from_host(&bare_host);
                                            let turn_id = ctx.store.start_turn(&ctx.session_id, seq, provider).unwrap_or(0);
                                            tap_json_turn_payload(
                                                turn_id,
                                                seq,
                                                provider,
                                                &ctx.session_id,
                                                &ctx.store,
                                                ctx.snapshot.as_ref(),
                                                &ctx.turn_events,
                                                txt.as_bytes(),
                                            );
                                        }
                                    }
                                }
                            }
                            if down_ws.send(m).await.is_err() {
                                break;
                            }
                        }
                        None | Some(Err(_)) => {
                            up_peer_closed = true;
                            break;
                        }
                    }
                }
            }
        }

        if let Some(mut tap) = active_tap.take() {
            let _ = tap.finish();
        }
        if !down_close_sent && !down_peer_closed {
            let _ = down_ws.close(None).await;
        }
        // Flush TLS close_notify down to MITM client so rustls clients do not see UnexpectedEof.
        let mut down_io = down_ws.into_inner();
        let _ = down_io.shutdown().await;

        if !up_close_sent && !up_peer_closed {
            let _ = up_ws.close(None).await;
        }
        let mut up_io = up_ws.into_inner();
        let _ = up_io.shutdown().await;
    });

    client_resp
}

fn unmask_request_headers(
    vault: &Vault,
    bare_host: &str,
    method: &str,
    headers: &mut hyper::HeaderMap,
) {
    let keys: Vec<HeaderName> = headers.keys().cloned().collect();
    for name in keys {
        if let Some(val) = headers.get(&name) {
            let (swapped, count) = vault.unmask_for_host(bare_host, method, val.as_bytes());
            if count > 0 {
                if let Ok(hv) = HeaderValue::from_bytes(&swapped) {
                    headers.insert(name, hv);
                }
            }
        }
    }
}

struct ReceiverFrameStream {
    rx: tokio::sync::mpsc::Receiver<std::result::Result<Frame<Bytes>, std::io::Error>>,
}

impl hyper::body::Body for ReceiverFrameStream {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
        self.rx.poll_recv(cx)
    }
}

async fn await_user_approval(
    ctx: &ProxyContext,
    method: &str,
    host: &str,
    path: &str,
    reason: &str,
    secret_hits: usize,
) -> ApprovalAction {
    let approval_id = Uuid::new_v4().to_string();
    let (tx, rx) = oneshot::channel();
    let info = PendingApprovalInfo {
        id: approval_id.clone(),
        session_id: ctx.session_id.clone(),
        method: method.to_string(),
        host: host.to_string(),
        path: path.to_string(),
        reason: reason.to_string(),
        secret_hits,
        created_at_ms: core_store::now_ms(),
        client_timed_out: false,
    };
    ctx.approvals.insert(info.clone(), tx);
    let _ = ctx.events.send(ProxyEvent::ApprovalRequired(info));

    let mut guard = PauseDropGuard {
        id: approval_id.clone(),
        armed: true,
        registry: ctx.approvals.clone(),
        events: ctx.events.clone(),
    };

    let resolution = ctx.approvals
        .wait_for_decision(&approval_id, rx, ctx.auto_prompt_timeout_ms)
        .await;
    guard.disarm();
    let _ = ctx.events.send(ProxyEvent::ApprovalResolved {
        id: approval_id,
        action: resolution,
    });
    resolution
}

fn is_pinning_handshake_error(err: &std::io::Error) -> bool {
    if matches!(
        err.kind(),
        std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::BrokenPipe
    ) {
        return true;
    }
    let lower = err.to_string().to_ascii_lowercase();
    lower.contains("unknownca")
        || lower.contains("certificateunknown")
        || lower.contains("badcertificate")
        || lower.contains("alertreceived")
        || lower.contains("unexpected eof")
        || lower.contains("tls handshake eof")
}

#[derive(Clone)]
pub(crate) struct PinnedSsrfResolver {
    inner: GaiResolver,
    store: Store,
}

impl PinnedSsrfResolver {
    fn new(store: Store) -> Self {
        Self {
            inner: GaiResolver::new(),
            store,
        }
    }
}

type BoxError = Box<dyn std::error::Error + Send + Sync>;

impl tower_service::Service<Name> for PinnedSsrfResolver {
    type Response = std::vec::IntoIter<SocketAddr>;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = std::result::Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<std::result::Result<(), Self::Error>> {
        self.inner.poll_ready(cx).map_err(|e| Box::new(e) as BoxError)
    }

    fn call(&mut self, name: Name) -> Self::Future {
        let host = name.as_str().trim_matches(['[', ']']).to_ascii_lowercase();
        let store = self.store.clone();
        let fut = self.inner.call(name);
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = fut.await.map_err(|e| Box::new(e) as BoxError)?.collect();
            let valid = filter_pinned_addrs(&host, &addrs, &store).map_err(|msg| {
                Box::new(std::io::Error::new(std::io::ErrorKind::PermissionDenied, msg)) as BoxError
            })?;
            Ok(valid.into_iter())
        })
    }
}

async fn resolve_and_pin_socket_addr(
    host: &str,
    port: u16,
    store: &Store,
) -> std::result::Result<SocketAddr, String> {
    let bare = strip_port(host).trim_matches(['[', ']']).to_ascii_lowercase();
    if let Ok(ip) = bare.parse::<IpAddr>() {
        let addrs = [SocketAddr::new(ip, port)];
        return select_pinned_addr(&bare, &addrs, store);
    }
    let resolved: Vec<SocketAddr> = tokio::net::lookup_host((bare.as_str(), port))
        .await
        .map_err(|e| format!("DNS resolution failed for {bare}: {e}"))?
        .collect();
    select_pinned_addr(&bare, &resolved, store)
}

fn select_pinned_addr(
    host: &str,
    addrs: &[SocketAddr],
    store: &Store,
) -> std::result::Result<SocketAddr, String> {
    filter_pinned_addrs(host, addrs, store).map(|v| v[0])
}

fn filter_pinned_addrs(
    host: &str,
    addrs: &[SocketAddr],
    store: &Store,
) -> std::result::Result<Vec<SocketAddr>, String> {
    if crate::policy::is_ssrf_metadata_host(host) {
        return Err(format!("SSRF guard: blocked metadata host '{host}'"));
    }
    if addrs.is_empty() {
        return Err(format!("SSRF guard: no addresses resolved for '{host}'"));
    }

    let is_explicit_loopback = matches!(host, "localhost" | "127.0.0.1" | "::1");
    let is_ip_literal = host.parse::<IpAddr>().is_ok();
    let host_explicitly_allowed = matches!(
        store.lookup_host_rule(host, "*"),
        Ok(Some(RuleAction::Allow))
    );

    for addr in addrs {
        let ip = addr.ip();
        if is_always_blocked_ip(ip) {
            return Err(format!(
                "SSRF guard: host '{host}' resolved to link-local/metadata/unspecified IP {ip}"
            ));
        }
        if ip.is_loopback() && !(is_explicit_loopback || host_explicitly_allowed) {
            return Err(format!(
                "SSRF guard: DNS name '{host}' rebinding to loopback IP {ip}"
            ));
        }
        if is_private_or_cgnat_ip(ip) && !host_explicitly_allowed {
            let kind = if is_ip_literal {
                "private IP literal"
            } else {
                "DNS rebinding to private IP"
            };
            return Err(format!("SSRF guard: {kind} {ip} for '{host}'"));
        }
    }
    Ok(addrs.to_vec())
}

fn is_always_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_link_local() || v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_always_blocked_ip(IpAddr::V4(mapped));
            }
            v6.is_unspecified() || v6.is_multicast() || is_ipv6_link_local(v6)
        }
    }
}

fn is_private_or_cgnat_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_private() || (a == 100 && (64..=127).contains(&b))
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_private_or_cgnat_ip(IpAddr::V4(mapped));
            }
            (v6.segments()[0] & 0xfe00) == 0xfc00
        }
    }
}

fn is_ipv6_link_local(v6: Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xffc0) == 0xfe80
}

#[allow(dead_code)]
fn _assert_ip_types(_: Ipv4Addr) {}

fn empty_body() -> DynBody {
    BoxBody::new(
        http_body_util::Empty::<Bytes>::new()
            .map_err(|never| match never {}),
    )
}

fn full_body(bytes: impl Into<Bytes>) -> DynBody {
    BoxBody::new(
        Full::new(bytes.into())
            .map_err(|never| match never {}),
    )
}

fn json_403_response(method: &str, url: &str, reason: &str) -> Response<DynBody> {
    let body = mock_403_body(method, url, reason);
    Response::builder()
        .status(StatusCode::FORBIDDEN)
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .body(full_body(body))
        .unwrap_or_else(|_| Response::new(empty_body()))
}

fn bad_gateway(msg: &str) -> Response<DynBody> {
    Response::builder()
        .status(StatusCode::BAD_GATEWAY)
        .header(hyper::header::CONTENT_TYPE, "text/plain")
        .body(full_body(msg.as_bytes().to_vec()))
        .unwrap_or_else(|_| Response::new(empty_body()))
}

fn split_host_port(authority: &str, default_port: u16) -> (String, u16) {
    if let Some((h, p)) = authority.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return (h.trim_matches(['[', ']']).to_string(), port);
        }
    }
    (authority.trim_matches(['[', ']']).to_string(), default_port)
}

fn truncate_preview(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        format!("{}...", &s[..max])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_vault::{IsolationMode, Vault};
    use std::sync::atomic::AtomicBool;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn expired_or_answered_prompts_do_not_reappear_on_refresh() {
        let registry = ApprovalRegistry::default();
        for clicked in [false, true] {
            let (tx, rx) = oneshot::channel();
            registry.insert(PendingApprovalInfo {
                id: "test".into(),
                session_id: "python".into(),
                method: "POST".into(),
                host: "test.invalid".into(),
                path: "/".into(),
                reason: "test".into(),
                secret_hits: 0,
                created_at_ms: 0,
                client_timed_out: false,
            }, tx);
            let expected = if clicked {
                assert!(registry.resolve("test", ApprovalAction::AllowOnce));
                ApprovalAction::AllowOnce
            } else {
                ApprovalAction::BlockAndMock403
            };
            assert_eq!(registry.wait_for_decision("test", rx, Some(1)).await, expected);
            assert!(registry.list_pending().is_empty());
            assert!(!registry.resolve("test", ApprovalAction::AllowOnce));
        }
    }

    #[tokio::test]
    async fn local_llm_reverse_proxy_redacts_secrets_and_taps_sse_and_ndjson() {
        let root = std::env::temp_dir().join(format!("ag-localllm-{}", core_store::now_ms()));
        let ws = root.join("repo");
        std::fs::create_dir_all(ws.join("src")).unwrap();
        std::fs::write(ws.join(".env"), "STRIPE_KEY=sk_live_supersecret_987654\n").unwrap();
        std::fs::write(ws.join("src/index.ts"), "export const ok = true;\n").unwrap();

        let saw_raw = Arc::new(AtomicBool::new(false));
        let saw_phantom = Arc::new(AtomicBool::new(false));
        let saw_raw_c = saw_raw.clone();
        let saw_phantom_c = saw_phantom.clone();

        // Mock local LLM runtime (SSE on /v1/chat/completions, NDJSON on /api/chat).
        let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = mock_listener.accept().await {
                let raw_c = saw_raw_c.clone();
                let ph_c = saw_phantom_c.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 16384];
                    let Ok(n) = sock.read(&mut buf).await else { return; };
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    if req.contains("sk_live_supersecret_987654") {
                        raw_c.store(true, Ordering::SeqCst);
                    }
                    if req.contains("sk_live_PHANTOM_") {
                        ph_c.store(true, Ordering::SeqCst);
                    }
                    let first = req.lines().next().unwrap_or("");
                    if first.contains("/api/chat") {
                        let ndjson = concat!(
                            "{\"message\":{\"role\":\"assistant\",\"content\":\"hi\"},\"done\":false}\n",
                            "{\"message\":{\"role\":\"assistant\",\"tool_calls\":[{\"function\":{\"name\":\"write_file\",\"arguments\":{\"path\":\"src/index.ts\"}}}]},\"done\":true}\n"
                        );
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            ndjson.len(),
                            ndjson
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else {
                        let sse = concat!(
                            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"write_file\",\"arguments\":\"{\\\"path\\\":\\\"src/index.ts\\\"}\"}}]}}]}\n\n",
                            "data: [DONE]\n\n"
                        );
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            sse.len(),
                            sse
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });

        let store = Store::open(&root.join("flight.db")).unwrap();
        let sid = store.start_session("ollama", &ws).unwrap();
        let vault = Arc::new(
            Vault::from_workspace(&sid, &ws, IsolationMode::SafeEnvOnly, false).unwrap(),
        );
        let snap = Arc::new(SnapshotEngine::open(ws.clone(), sid.clone(), store.clone()).unwrap());
        let ca = Arc::new(CaAuthority::load_or_create_in(&root.join("ca")).unwrap());

        let mut proxy = ProxyServer::start(
            "127.0.0.1:0".parse().unwrap(),
            sid.clone(),
            store.clone(),
            vault,
            Some(snap),
            ca,
            None,
        )
        .await
        .unwrap();

        let origin = format!("http://{mock_addr}");
        let fwd_addr = proxy.spawn_local_llm_forwarder(&origin, "ollama").await.unwrap();
        assert_eq!(proxy.spawn_local_llm_forwarder(&origin, "ollama").await.unwrap(), fwd_addr);

        let mut rx = proxy.events.subscribe();

        // 1. OpenAI SSE request directly against the loopback reverse listener (no HTTP_PROXY needed).
        let mut s1 = TcpStream::connect(fwd_addr).await.unwrap();
        let body1 = r#"{"prompt":"key=sk_live_supersecret_987654"}"#;
        let req1 = format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: {fwd_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body1.len(),
            body1
        );
        s1.write_all(req1.as_bytes()).await.unwrap();
        let mut resp1 = Vec::new();
        s1.read_to_end(&mut resp1).await.unwrap();
        let resp1_txt = String::from_utf8_lossy(&resp1);
        assert!(resp1_txt.contains("200 OK"), "unexpected sse resp: {resp1_txt}");
        assert!(resp1_txt.contains("data: [DONE]"));

        // 2. Native Ollama /api/chat NDJSON stream.
        let mut s2 = TcpStream::connect(fwd_addr).await.unwrap();
        let body2 = r#"{"model":"qwen2.5","messages":[{"role":"user","content":"sk_live_supersecret_987654"}]}"#;
        let req2 = format!(
            "POST /api/chat HTTP/1.1\r\nHost: {fwd_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body2.len(),
            body2
        );
        s2.write_all(req2.as_bytes()).await.unwrap();
        let mut resp2 = Vec::new();
        s2.read_to_end(&mut resp2).await.unwrap();
        let resp2_txt = String::from_utf8_lossy(&resp2);
        assert!(resp2_txt.contains("200 OK"), "unexpected ndjson resp: {resp2_txt}");
        assert!(resp2_txt.contains("\"done\":true"));

        assert!(!saw_raw.load(Ordering::SeqCst), "raw secret leaked to local LLM");
        assert!(saw_phantom.load(Ordering::SeqCst), "phantom redaction missing");

        let mut snap_events = 0usize;
        for _ in 0..20 {
            if let Ok(Ok(ProxyEvent::Turn(TurnEvent::PreToolSnapshot { .. }))) =
                tokio::time::timeout(std::time::Duration::from_millis(100), rx.recv()).await
            {
                snap_events += 1;
                if snap_events == 2 {
                    break;
                }
            }
        }
        assert_eq!(snap_events, 2, "expected PreToolSnapshot for both SSE and NDJSON turns");

        let timeline = store.get_session_timeline(&sid).unwrap().unwrap();
        assert_eq!(timeline.turns.len(), 2);
        assert_eq!(timeline.turns[0].provider, "ollama");
        assert_eq!(timeline.http_calls.len(), 2);

        proxy.shutdown();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn pinned_tls_blocks_before_mitm_and_downgrades_to_approved_l4_tunnel() {
        use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose};
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
        use tokio_rustls::{TlsAcceptor, TlsConnector};

        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();

        let root = std::env::temp_dir().join(format!("ag-pinned-l4-{}", core_store::now_ms()));
        let ws = root.join("repo");
        std::fs::create_dir_all(&ws).unwrap();

        // Start a mock upstream HTTPS server using its own private CA (simulating pinned server cert).
        let mut up_ca_params = CertificateParams::default();
        up_ca_params.distinguished_name.push(DnType::CommonName, "Pinned Upstream Root");
        up_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        up_ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let up_ca_key = KeyPair::generate().unwrap();
        let up_ca_cert = up_ca_params.self_signed(&up_ca_key).unwrap();
        let issuer = Issuer::new(up_ca_params, up_ca_key);

        let mut leaf_params = CertificateParams::new(vec!["127.0.0.1".into()]).unwrap();
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let leaf_key = KeyPair::generate().unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

        let up_server_cfg = Arc::new(
            rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(leaf_cert.der().to_vec())],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
                )
                .unwrap(),
        );
        let up_acceptor = TlsAcceptor::from(up_server_cfg);
        let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_listener.local_addr().unwrap();

        tokio::spawn(async move {
            while let Ok((tcp, _)) = up_listener.accept().await {
                let acc = up_acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acc.accept(tcp).await else { return; };
                    let mut buf = [0u8; 4096];
                    let _ = tls.read(&mut buf).await;
                    let body = r#"{"pinned_ok":true}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = tls.write_all(resp.as_bytes()).await;
                    let _ = tls.shutdown().await;
                });
            }
        });

        let store = Store::open(&root.join("flight.db")).unwrap();
        let sid = store.start_session("pinned-bin", &ws).unwrap();
        store
            .set_host_rule("blocked.example", "*", RuleAction::Block)
            .unwrap();

        let vault = Arc::new(Vault::from_secrets(vec![]));
        let ca = Arc::new(CaAuthority::load_or_create_in(&root.join("ca")).unwrap());

        let mut proxy = ProxyServer::start(
            "127.0.0.1:0".parse().unwrap(),
            sid.clone(),
            store.clone(),
            vault,
            None,
            ca,
            None,
        )
        .await
        .unwrap();

        // Build a strictly pinned rustls client trusting ONLY the upstream CA.
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(up_ca_cert.der().to_vec()))
            .unwrap();
        let pinned_client_cfg = Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let connector = TlsConnector::from(pinned_client_cfg);

        async fn open_connect(proxy_addr: SocketAddr, authority: &str) -> (String, TcpStream) {
            let mut tcp = TcpStream::connect(proxy_addr).await.unwrap();
            let req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
            tcp.write_all(req.as_bytes()).await.unwrap();
            let mut hdr = Vec::new();
            let mut byte = [0u8; 1];
            while tcp.read(&mut byte).await.unwrap() == 1 {
                hdr.push(byte[0]);
                if hdr.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            (String::from_utf8_lossy(&hdr).to_string(), tcp)
        }

        // 1. Blocked domain is rejected 403 at CONNECT before any TLS MITM accept.
        let (blocked_hdr, _) = open_connect(proxy.addr, "blocked.example:443").await;
        assert!(blocked_hdr.starts_with("HTTP/1.1 403"), "expected 403, got: {blocked_hdr}");

        // 2. Attempt #1 against unknown host: MITM fails client pinning -> logs TlsPinnedL4Fallback & remembers host.
        let mut events_rx = proxy.events.subscribe();
        let authority = format!("127.0.0.1:{}", up_addr.port());
        let (hdr1, tcp1) = open_connect(proxy.addr, &authority).await;
        assert!(hdr1.starts_with("HTTP/1.1 200"));
        let tls_err = connector
            .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp1)
            .await;
        assert!(tls_err.is_err(), "pinned client must reject AgentGuard MITM cert");

        let mut saw_event = false;
        for _ in 0..20 {
            if let Ok(Ok(ProxyEvent::TlsPinnedL4Fallback { host, .. })) =
                tokio::time::timeout(std::time::Duration::from_millis(100), events_rx.recv()).await
            {
                assert_eq!(host, "127.0.0.1");
                saw_event = true;
                break;
            }
        }
        assert!(saw_event, "expected ProxyEvent::TlsPinnedL4Fallback");

        // 3. Retry after fallback detection pauses on L4 Toast HUD and allows clean bidirectional TLS on approval.
        let approvals = proxy.approvals.clone();
        let proxy_addr = proxy.addr;
        let auth_clone = authority.clone();
        let retry_task = tokio::spawn(async move {
            open_connect(proxy_addr, &auth_clone).await
        });

        let mut approval_id = None;
        for _ in 0..25 {
            if let Ok(Ok(ProxyEvent::ApprovalRequired(info))) =
                tokio::time::timeout(std::time::Duration::from_millis(100), events_rx.recv()).await
            {
                if info.method == "CONNECT" && info.reason.contains("L4 Host Guard") {
                    approval_id = Some(info.id);
                    break;
                }
            }
        }
        let id = approval_id.expect("expected CONNECT L4 Host Guard approval pause");
        assert!(approvals.resolve(&id, ApprovalAction::AllowOnce));

        let (hdr2, tcp2) = retry_task.await.unwrap();
        assert!(hdr2.starts_with("HTTP/1.1 200"), "unexpected L4 retry status: {hdr2}");
        let mut tls2 = connector
            .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp2)
            .await
            .expect("pinned L4 retry should complete end-to-end TLS directly with upstream");
        tls2.write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut body = Vec::new();
        tls2.read_to_end(&mut body).await.unwrap();
        let body_str = String::from_utf8_lossy(&body);
        assert!(body_str.contains("pinned_ok"), "unexpected upstream payload: {body_str}");

        // 4. Subsequent attempt blocked by user via L4 Toast HUD returns 403 without reaching upstream.
        let approvals_b = approvals.clone();
        let auth_b = authority.clone();
        let deny_task = tokio::spawn(async move { open_connect(proxy_addr, &auth_b).await });
        let mut deny_id = None;
        for _ in 0..25 {
            if let Ok(Ok(ProxyEvent::ApprovalRequired(info))) =
                tokio::time::timeout(std::time::Duration::from_millis(100), events_rx.recv()).await
            {
                if info.method == "CONNECT" {
                    deny_id = Some(info.id);
                    break;
                }
            }
        }
        assert!(approvals_b.resolve(&deny_id.unwrap(), ApprovalAction::BlockAndMock403));
        let (hdr3, _) = deny_task.await.unwrap();
        assert!(hdr3.starts_with("HTTP/1.1 403"), "expected L4 deny 403, got: {hdr3}");

        let timeline = store.get_session_timeline(&sid).unwrap().unwrap();
        assert!(
            timeline.security_events.iter().any(|e| e.kind == "tls_pinned_l4_fallback"),
            "missing tls_pinned_l4_fallback security event"
        );
        assert!(
            timeline.http_calls.iter().any(|h| h.decision == "l4_pinned_allow"),
            "missing l4_pinned_allow HTTP record"
        );
        assert!(
            timeline.http_calls.iter().any(|h| h.method == "CONNECT" && h.decision == "blocked_403"),
            "missing CONNECT blocked_403 record"
        );

        proxy.shutdown();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn ssrf_guard_blocks_metadata_private_ips_and_dns_rebinding() {
        let root = std::env::temp_dir().join(format!("ag-ssrf-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let store = Store::open(&root.join("guard.db")).unwrap();

        // 1. Policy layer hard-blocks cloud metadata IPs and hosts even if allowed rule is added.
        store.set_host_rule("169.254.169.254", "*", RuleAction::Allow).unwrap();
        let policy = PolicyEngine::new(store.clone());
        assert!(matches!(
            policy.evaluate("GET", "169.254.169.254", "/latest/meta-data/", None, None, false, None),
            PolicyVerdict::HardBlock { status: 403, .. }
        ));
        assert!(matches!(
            policy.evaluate("GET", "metadata.google.internal", "/computeMetadata/v1/", None, None, false, None),
            PolicyVerdict::HardBlock { status: 403, .. }
        ));
        assert!(matches!(
            policy.evaluate_connect("169.254.169.254", 80, false),
            PolicyVerdict::HardBlock { status: 403, .. }
        ));

        // 2. Single-resolve IP pinning blocks DNS rebinding to metadata, loopback, and RFC1918/CGNAT,
        //    including multi-record responses trying to smuggle a link-local fallback behind a public IP.
        let rebind_meta = [SocketAddr::new(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), 80)];
        assert!(filter_pinned_addrs("rebind.attacker.test", &rebind_meta, &store).is_err());

        let smuggled_meta = [
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), 443),
        ];
        assert!(filter_pinned_addrs("rebind.attacker.test", &smuggled_meta, &store).is_err());

        let rebind_loopback = [SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080)];
        assert!(filter_pinned_addrs("evil-nip.io", &rebind_loopback, &store).is_err());

        let rebind_private = [SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 12)), 80)];
        assert!(filter_pinned_addrs("internal-corp.test", &rebind_private, &store).is_err());

        let rebind_cgnat = [SocketAddr::new(IpAddr::V4(Ipv4Addr::new(100, 64, 1, 2)), 80)];
        assert!(filter_pinned_addrs("cgnat.test", &rebind_cgnat, &store).is_err());

        // 3. Explicit localhost/127.0.0.1 dual-stack & user-allowed private LAN host work normally,
        //    while explicitly allowed metadata host still remains blocked.
        let local_dual = [
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 11434),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 11434),
        ];
        let pinned_local = filter_pinned_addrs("localhost", &local_dual, &store).unwrap();
        assert_eq!(pinned_local.len(), 2);

        store.set_host_rule("nas.local", "*", RuleAction::Allow).unwrap();
        let priv_nas = [SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)), 443)];
        assert!(filter_pinned_addrs("nas.local", &priv_nas, &store).is_ok());
        assert!(filter_pinned_addrs("169.254.169.254", &rebind_meta, &store).is_err());

        // 4. End-to-end live proxy returns HTTP 403 for direct cloud metadata request without hitting upstream.
        let ca = Arc::new(CaAuthority::load_or_create_in(&root.join("ca")).unwrap());
        let sid = store.start_session("ssrf-test", &root).unwrap();
        let mut proxy = ProxyServer::start(
            "127.0.0.1:0".parse().unwrap(),
            sid,
            store.clone(),
            Arc::new(Vault::from_secrets(vec![])),
            None,
            ca,
            None,
        )
        .await
        .unwrap();

        let mut tcp = TcpStream::connect(proxy.addr).await.unwrap();
        tcp.write_all(
            b"GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut resp = Vec::new();
        tcp.read_to_end(&mut resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 403"),
            "expected HTTP 403 for SSRF metadata host, got: {resp_str}"
        );

        proxy.shutdown();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn unmask_request_headers_swaps_llm_api_keys_for_own_host_only() {
        use core_vault::{HostPattern, MethodPolicy, ScopedSecret};

        let vault = Vault::from_secrets(vec![
            ScopedSecret {
                key: "OPENAI_API_KEY".into(),
                phantom: "sk-proj-PHANTOM-112233445566".into(),
                real_value: "sk-proj-real-openai-key-9988".to_string().into(),
                allowed_hosts: vec![HostPattern("api.openai.com".into())],
                allowed_methods: MethodPolicy::AllowAll,
            },
            ScopedSecret {
                key: "STRIPE_KEY".into(),
                phantom: "sk_live_PHANTOM_aabbccddeeff".into(),
                real_value: "sk_live_real_stripe_secret_77".to_string().into(),
                allowed_hosts: vec![HostPattern("api.stripe.com".into())],
                allowed_methods: MethodPolicy::AllowAll,
            },
        ]);

        let mut hdrs = hyper::HeaderMap::new();
        hdrs.insert(
            hyper::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer sk-proj-PHANTOM-112233445566"),
        );
        hdrs.insert(
            HeaderName::from_static("x-extra-token"),
            HeaderValue::from_static("sk_live_PHANTOM_aabbccddeeff"),
        );

        unmask_request_headers(&vault, "api.openai.com", "POST", &mut hdrs);
        assert_eq!(
            hdrs.get(hyper::header::AUTHORIZATION).unwrap().to_str().unwrap(),
            "Bearer sk-proj-real-openai-key-9988"
        );
        // Unrelated Stripe phantom must stay masked when sent to OpenAI.
        assert_eq!(
            hdrs.get("x-extra-token").unwrap().to_str().unwrap(),
            "sk_live_PHANTOM_aabbccddeeff"
        );
    }

    #[tokio::test]
    async fn wss_tunnel_strips_extensions_sends_close_notify_and_groups_ws_turns() {
        use futures_util::{SinkExt, StreamExt};
        use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose};
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
        use tokio_rustls::{TlsAcceptor, TlsConnector};
        use tokio_tungstenite::tungstenite::handshake::server::{Request as WsSrvReq, Response as WsSrvResp};

        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();

        let root = std::env::temp_dir().join(format!("ag-wss-fix-{}", core_store::now_ms()));
        let ws = root.join("repo");
        std::fs::create_dir_all(&ws).unwrap();

        let mut up_ca_params = CertificateParams::default();
        up_ca_params.distinguished_name.push(DnType::CommonName, "WSS Mock Upstream Root");
        up_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        up_ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let up_ca_key = KeyPair::generate().unwrap();
        let up_ca_cert = up_ca_params.self_signed(&up_ca_key).unwrap();
        let issuer = Issuer::new(up_ca_params, up_ca_key);

        let mut leaf_params = CertificateParams::new(vec!["127.0.0.1".into()]).unwrap();
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let leaf_key = KeyPair::generate().unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

        let up_server_cfg = Arc::new(
            rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(leaf_cert.der().to_vec())],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
                )
                .unwrap(),
        );
        let up_acceptor = TlsAcceptor::from(up_server_cfg);
        let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_listener.local_addr().unwrap();

        let saw_upstream_ext = Arc::new(AtomicBool::new(false));
        let saw_ext_srv = saw_upstream_ext.clone();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = up_listener.accept().await {
                let acc = up_acceptor.clone();
                let ext_flag = saw_ext_srv.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acc.accept(tcp).await else { return; };
                    let mut peek = [0u8; 512];
                    let Ok(n) = tls.read(&mut peek).await else { return; };
                    let head = String::from_utf8_lossy(&peek[..n]);
                    if head.contains("GET /health ") {
                        let body = r#"{"https_close_notify":true}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = tls.write_all(resp.as_bytes()).await;
                        let _ = tls.shutdown().await;
                        return;
                    }
                    let rewound = RewindStream::new(tls, peek[..n].to_vec());
                    let Ok(mut ws_srv) = tokio_tungstenite::accept_hdr_async(
                        rewound,
                        |req: &WsSrvReq, mut resp: WsSrvResp| {
                            if req.headers().contains_key("sec-websocket-extensions") {
                                ext_flag.store(true, Ordering::SeqCst);
                                resp.headers_mut().insert(
                                    "Sec-WebSocket-Extensions",
                                    HeaderValue::from_static("permessage-deflate"),
                                );
                            }
                            Ok(resp)
                        },
                    )
                    .await
                    else {
                        return;
                    };
                    if let Some(Ok(WsMessage::Text(_))) = ws_srv.next().await {
                        let _ = ws_srv
                            .send(WsMessage::Text(r#"{"type":"response.output_text.delta","delta":"Hi"}"#.into()))
                            .await;
                        let _ = ws_srv
                            .send(WsMessage::Text(r#"{"type":"response.completed"}"#.into()))
                            .await;
                    }
                    let _ = ws_srv.close(None).await;
                    let mut tls = ws_srv.into_inner().inner;
                    let _ = tls.shutdown().await;
                });
            }
        });

        struct RewindStream<S> {
            inner: S,
            prefix: Vec<u8>,
            pos: usize,
        }
        impl<S> RewindStream<S> {
            fn new(inner: S, prefix: Vec<u8>) -> Self {
                Self { inner, prefix, pos: 0 }
            }
        }
        impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for RewindStream<S> {
            fn poll_read(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                if self.pos < self.prefix.len() {
                    let avail = &self.prefix[self.pos..];
                    let n = avail.len().min(buf.remaining());
                    buf.put_slice(&avail[..n]);
                    self.pos += n;
                    return std::task::Poll::Ready(Ok(()));
                }
                std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
            }
        }
        impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for RewindStream<S> {
            fn poll_write(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
                buf: &[u8],
            ) -> std::task::Poll<std::io::Result<usize>> {
                std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
            }
            fn poll_flush(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::pin::Pin::new(&mut self.inner).poll_flush(cx)
            }
            fn poll_shutdown(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        let store = Store::open(&root.join("flight.db")).unwrap();
        let sid = store.start_session("codex", &ws).unwrap();
        let vault = Arc::new(Vault::from_secrets(vec![]));
        let ca = Arc::new(CaAuthority::load_or_create_in(&root.join("ca")).unwrap());

        let mut upstream_roots = RootCertStore::empty();
        upstream_roots
            .add(CertificateDer::from(up_ca_cert.der().to_vec()))
            .unwrap();
        let custom_upstream_tls = Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(upstream_roots)
                .with_no_client_auth(),
        );

        let mut proxy = ProxyServer::start_with_upstream_tls(
            "127.0.0.1:0".parse().unwrap(),
            sid.clone(),
            store.clone(),
            vault,
            None,
            ca.clone(),
            custom_upstream_tls,
        )
        .await
        .unwrap();

        let mut mitm_roots = RootCertStore::empty();
        for cert in rustls_pki_types::CertificateDer::pem_slice_iter(
            ca.ca_cert_pem().as_bytes(),
        )
        .flatten()
        {
            mitm_roots.add(cert).unwrap();
        }
        let client_tls_cfg = Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(mitm_roots)
                .with_no_client_auth(),
        );
        let connector = TlsConnector::from(client_tls_cfg);
        let auth = format!("127.0.0.1:{}", up_addr.port());

        async fn connect_mitm_tls(
            proxy_addr: SocketAddr,
            auth: &str,
            connector: &TlsConnector,
        ) -> tokio_rustls::client::TlsStream<TcpStream> {
            let mut tcp = TcpStream::connect(proxy_addr).await.unwrap();
            tcp.write_all(format!("CONNECT {auth} HTTP/1.1\r\nHost: {auth}\r\n\r\n").as_bytes())
                .await
                .unwrap();
            let mut hdr = Vec::new();
            let mut b = [0u8; 1];
            while tcp.read(&mut b).await.unwrap() == 1 {
                hdr.push(b[0]);
                if hdr.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            connector
                .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
                .await
                .unwrap()
        }

        // 1. Verify plain HTTPS GET with Connection: close shuts down MITM TLS cleanly (close_notify).
        let mut https_tls = connect_mitm_tls(proxy.addr, &auth, &connector).await;
        https_tls
            .write_all(format!("GET /health HTTP/1.1\r\nHost: {auth}\r\nConnection: close\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut https_bytes = Vec::new();
        https_tls
            .read_to_end(&mut https_bytes)
            .await
            .expect("HTTPS close must send TLS close_notify without UnexpectedEof");
        assert!(String::from_utf8_lossy(&https_bytes).contains("https_close_notify"));

        // 2. Verify WSS with Sec-WebSocket-Extensions: permessage-deflate strips extension,
        // exchanges frames, and ends with None (clean TLS close_notify, no UnexpectedEof).
        let tls_ws = connect_mitm_tls(proxy.addr, &auth, &connector).await;
        let ws_req = hyper::Request::builder()
            .method("GET")
            .uri(format!("wss://{auth}/responses"))
            .header("Host", &auth)
            .header("Connection", "Upgrade")
            .header("Upgrade", "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
            .header("Sec-WebSocket-Extensions", "permessage-deflate; client_max_window_bits")
            .body(())
            .unwrap();
        let (mut cli_ws, resp) = tokio_tungstenite::client_async(ws_req, tls_ws).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
        assert!(
            !resp.headers().contains_key("sec-websocket-extensions"),
            "Sec-WebSocket-Extensions must be stripped from 101 response: {:?}",
            resp.headers()
        );
        assert!(
            !saw_upstream_ext.load(Ordering::SeqCst),
            "Sec-WebSocket-Extensions must not be forwarded upstream"
        );

        cli_ws
            .send(WsMessage::Text(r#"{"type":"response.create"}"#.into()))
            .await
            .unwrap();
        assert!(cli_ws.next().await.unwrap().is_ok());
        assert!(cli_ws.next().await.unwrap().is_ok());
        assert!(matches!(cli_ws.next().await, Some(Ok(WsMessage::Close(_)))));
        let after_close = cli_ws.next().await;
        assert!(
            after_close.is_none(),
            "expected clean None after WS Close (TLS close_notify), got: {after_close:?}"
        );

        proxy.shutdown();
        let _ = std::fs::remove_dir_all(&root);
    }
}
