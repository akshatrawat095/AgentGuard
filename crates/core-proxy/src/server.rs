use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use bytes::Bytes;
use core_mcp::{McpDecision, SchemaTracker, evaluate_tool_call};
use core_snapshot::SnapshotEngine;
use core_store::{HttpCallRecord, McpFrameRecord, RuleAction, Store};
use core_vault::Vault;
use dashmap::DashMap;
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
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::RootCertStore;
use serde::{Deserialize, Serialize};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, oneshot};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::tungstenite::protocol::Role as WsRole;
use uuid::Uuid;

use crate::ca::CaAuthority;
use crate::decompress::{Decompressed, MAX_INSPECT_BYTES, decode_bounded};
use crate::llm_tap::{SseTurnTap, TurnEvent, provider_from_host, tap_json_turn_payload};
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
    PinnedCaWarning { host: String, detail: String },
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
    pub approvals: ApprovalRegistry,
    pub mcp_schemas: SchemaTracker,
    pub events: broadcast::Sender<ProxyEvent>,
    pub turn_events: broadcast::Sender<TurnEvent>,
    pub turn_counter: Arc<AtomicI64>,
    pub client: Client<hyper_rustls::HttpsConnector<HttpConnector>, DynBody>,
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
    shutdown_tx: Option<oneshot::Sender<()>>,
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
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();

        let upstream_tls = build_upstream_tls_config();
        let https = HttpsConnectorBuilder::new()
            .with_tls_config((*upstream_tls).clone())
            .https_or_http()
            .enable_http1()
            .enable_http2()
            .build();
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
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _)) => {
                                let c = ctx.clone();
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
            shutdown_tx: Some(shutdown_tx),
        })
    }

    pub fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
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

async fn handle_outer_request(
    req: Request<Incoming>,
    ctx: ProxyContext,
) -> Result<Response<DynBody>, Infallible> {
    if req.method() == Method::CONNECT {
        let authority = req.uri().authority().map(|a| a.to_string()).unwrap_or_default();
        let (host, port) = split_host_port(&authority, 443);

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

    Ok(forward_http_request(req, ctx, "http", None).await)
}

async fn handle_connect_tunnel(
    upgraded: hyper::upgrade::Upgraded,
    host: String,
    port: u16,
    ctx: ProxyContext,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let server_cfg = ctx.ca.server_config_for_host(&host)?;
    let acceptor = TlsAcceptor::from(server_cfg);
    let io = TokioIo::new(upgraded);

    let tls_stream = match acceptor.accept(io).await {
        Ok(s) => s,
        Err(e) => {
            let msg = e.to_string();
            if msg.contains("UnknownCA")
                || msg.contains("CertificateUnknown")
                || msg.contains("BadCertificate")
                || msg.contains("AlertReceived")
            {
                let detail = format!("Pinned/Embedded-CA Warning: TLS handshake rejected for {host}:{port} ({msg})");
                tracing::warn!("{detail}");
                let _ = ctx.store.log_security_event(
                    Some(&ctx.session_id),
                    "pinned_or_embedded_ca",
                    "warn",
                    &detail,
                );
                let _ = ctx.events.send(ProxyEvent::PinnedCaWarning { host, detail });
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
                async move { Ok::<_, Infallible>(forward_http_request(req, c, "https", Some(hp)).await) }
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
) -> Response<DynBody> {
    let method = req.method().as_str().to_string();
    let is_ws = req
        .headers()
        .get(hyper::header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));

    let host_hdr = req
        .headers()
        .get(hyper::header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .or_else(|| req.uri().authority().map(|a| a.to_string()))
        .or(default_host)
        .unwrap_or_default();

    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());

    let bare_host = strip_port(&host_hdr).to_ascii_lowercase();
    let full_url = format!("{scheme}://{host_hdr}{path_and_query}");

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

    let verdict = ctx.policy.evaluate(
        &method,
        &host_hdr,
        &path_and_query,
        header_leak.as_deref(),
        body_leak.as_deref(),
        body_exceeded_cap,
        body_text,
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
            let approval_id = Uuid::new_v4().to_string();
            let (tx, rx) = oneshot::channel();
            let info = PendingApprovalInfo {
                id: approval_id.clone(),
                session_id: ctx.session_id.clone(),
                method: method.clone(),
                host: bare_host.clone(),
                path: path_and_query.clone(),
                reason: reason.clone(),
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

            let resolution = match ctx.auto_prompt_timeout_ms {
                Some(ms) => tokio::select! {
                    res = rx => res.unwrap_or(ApprovalAction::BlockAndMock403),
                    _ = tokio::time::sleep(std::time::Duration::from_millis(ms)) => ApprovalAction::BlockAndMock403,
                },
                None => rx.await.unwrap_or(ApprovalAction::BlockAndMock403),
            };
            guard.disarm();
            let _ = ctx.events.send(ProxyEvent::ApprovalResolved {
                id: approval_id,
                action: resolution,
            });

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

    let is_llm = ctx.policy.is_llm_host(&bare_host);

    // Strip proxy-specific headers and rewrite Accept-Encoding: identity on LLM hosts.
    parts.headers.remove(HeaderName::from_static("proxy-connection"));
    parts.headers.remove(HeaderName::from_static("proxy-authenticate"));
    parts.headers.remove(HeaderName::from_static("proxy-authorization"));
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

    // Also unmask phantom tokens inside outbound headers (e.g. Authorization: Bearer ...)
    // strictly for allowed_hosts.
    if !is_llm {
        let keys: Vec<HeaderName> = parts.headers.keys().cloned().collect();
        for name in keys {
            if let Some(val) = parts.headers.get(&name) {
                let (swapped, count) = ctx.vault.unmask_for_host(&bare_host, &method, val.as_bytes());
                if count > 0 {
                    if let Ok(hv) = HeaderValue::from_bytes(&swapped) {
                        parts.headers.insert(name, hv);
                    }
                }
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

    let upstream_uri: hyper::Uri = match full_url.parse() {
        Ok(u) => u,
        Err(e) => return bad_gateway(&format!("invalid upstream uri {full_url}: {e}")),
    };
    parts.uri = upstream_uri;

    let out_req = Request::from_parts(parts, full_body(final_body));
    let upstream_resp = match ctx.client.request(out_req).await {
        Ok(r) => r,
        Err(e) => return bad_gateway(&format!("upstream error for {full_url}: {e}")),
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

    // Zero-buffer SSE streaming tap for LLM endpoints.
    if is_llm && content_type.contains("text/event-stream") {
        let turn_seq = ctx.turn_counter.fetch_add(1, Ordering::Relaxed) + 1;
        let provider = provider_from_host(&bare_host);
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
        let proxy_ev_tx = ctx.events.clone();
        let mut turn_sub = ctx.turn_events.subscribe();
        tokio::spawn(async move {
            while let Ok(ev) = turn_sub.recv().await {
                let _ = proxy_ev_tx.send(ProxyEvent::Turn(ev));
            }
        });

        tokio::spawn(async move {
            while let Some(frame_res) = resp_body.frame().await {
                match frame_res {
                    Ok(frame) => {
                        if let Some(data) = frame.data_ref() {
                            let ready = tap.feed(data);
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
    if is_llm && content_type.contains("application/json") {
        let turn_seq = ctx.turn_counter.fetch_add(1, Ordering::Relaxed) + 1;
        let provider = provider_from_host(&bare_host);
        let turn_id = ctx
            .store
            .start_turn(&ctx.session_id, turn_seq, provider)
            .unwrap_or(0);
        let (resp_parts, resp_body) = upstream_resp.into_parts();
        let bytes = resp_body
            .collect()
            .await
            .map(|c| c.to_bytes())
            .unwrap_or_default();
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
        return Response::from_parts(resp_parts, full_body(bytes));
    }

    if content_type.contains("application/json") {
        let (resp_parts, resp_body) = upstream_resp.into_parts();
        let bytes = resp_body
            .collect()
            .await
            .map(|c| c.to_bytes())
            .unwrap_or_default();
        if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes) {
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
    let ws_url = format!("{ws_scheme}://{host_hdr}{path}");
    let (host_only, port) = split_host_port(host_hdr, if scheme == "https" { 443 } else { 80 });

    let tcp = match TcpStream::connect((host_only.as_str(), port)).await {
        Ok(s) => s,
        Err(e) => return bad_gateway(&format!("ws connect failed: {e}")),
    };

    let mut ws_req = hyper::Request::builder()
        .method("GET")
        .uri(&ws_url);
    for (k, v) in req.headers() {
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
        let Ok((up_ws, up_resp)) = tokio_tungstenite::client_async(built_req, tls).await else {
            return bad_gateway("upstream ws handshake failed");
        };
        spawn_ws_bridge(req, up_ws, up_resp, ctx, bare_host.to_string())
    } else {
        let Ok((up_ws, up_resp)) = tokio_tungstenite::client_async(built_req, tcp).await else {
            return bad_gateway("upstream ws handshake failed");
        };
        spawn_ws_bridge(req, up_ws, up_resp, ctx, bare_host.to_string())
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

    let mut resp_builder = Response::builder().status(up_resp.status());
    for (k, v) in up_resp.headers() {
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

        loop {
            tokio::select! {
                msg = down_ws.next() => {
                    match msg {
                        Some(Ok(mut m)) => {
                            if is_llm {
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
                        _ => break,
                    }
                }
                msg = up_ws.next() => {
                    match msg {
                        Some(Ok(m)) => {
                            if is_llm {
                                if let WsMessage::Text(txt) = &m {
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
                            if down_ws.send(m).await.is_err() {
                                break;
                            }
                        }
                        _ => break,
                    }
                }
            }
        }
    });

    client_resp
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
