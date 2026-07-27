use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{OriginalUri, Request, State};
use axum::http::{HeaderName, HeaderValue, Method, StatusCode};
use axum::response::Response;
use axum::routing::any;
use reqwest::Client;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

use crate::discovery::Advertisement;
use crate::protocol::{
    ClientHello, PROTOCOL_VERSION, PairDecision, PairResult, ProxyRequest, ProxyResponse,
    ServerHello, initiator_handshake, recv_secure, responder_handshake, send_secure,
};
use crate::state::{Identity, StatePaths, TrustStore, fingerprint, short_auth_string};

const MAX_HTTP_BODY: usize = 16 * 1024 * 1024;

#[derive(Clone)]
pub struct HostOptions {
    pub listen: SocketAddr,
    pub upstream: String,
    pub name: String,
    pub pairing_window: Duration,
    pub auto_approve_pairing: bool,
    pub discovery: bool,
    pub full_access: bool,
    pub state_paths: StatePaths,
}

#[derive(Clone)]
struct HostState {
    identity: Identity,
    trusted_clients: Arc<Mutex<TrustStore>>,
    trusted_clients_path: PathBuf,
    pairing_deadline: Instant,
    auto_approve_pairing: bool,
    pairing_prompt: Arc<tokio::sync::Mutex<()>>,
    name: String,
    upstream: String,
    http: Client,
    full_access: bool,
}

#[derive(Clone)]
pub struct ClientOptions {
    pub target: SocketAddr,
    pub listen: SocketAddr,
    pub name: String,
    pub auto_approve_pairing: bool,
    pub state_paths: StatePaths,
}

#[derive(Clone)]
struct ClientState {
    target: SocketAddr,
    identity: Identity,
    trusted_servers: Arc<Mutex<TrustStore>>,
    trusted_servers_path: PathBuf,
    name: String,
    auto_approve_pairing: bool,
}

pub async fn run_host(options: HostOptions) -> Result<()> {
    let identity = Identity::load_or_create(&options.state_paths)?;
    let trusted_path = options.state_paths.trusted_clients_path();
    let trusted_clients = TrustStore::load(&trusted_path)?;
    let listener = TcpListener::bind(options.listen)
        .await
        .with_context(|| format!("failed to listen on {}", options.listen))?;
    let local_addr = listener.local_addr()?;
    let device_id = identity.fingerprint()?;
    let _advertisement = if options.discovery {
        match Advertisement::register(&options.name, local_addr.port(), &device_id)? {
            Some(advertisement) => {
                println!(
                    "Discovery: {} advertised as {}",
                    options.name,
                    crate::discovery::SERVICE_TYPE
                );
                Some(advertisement)
            }
            None => {
                eprintln!("Warning: no non-loopback IP found; mDNS advertisement is disabled");
                None
            }
        }
    } else {
        None
    };

    let state = HostState {
        identity,
        trusted_clients: Arc::new(Mutex::new(trusted_clients)),
        trusted_clients_path: trusted_path,
        pairing_deadline: Instant::now() + options.pairing_window,
        auto_approve_pairing: options.auto_approve_pairing,
        pairing_prompt: Arc::new(tokio::sync::Mutex::new(())),
        name: options.name,
        upstream: options.upstream.trim_end_matches('/').to_string(),
        http: Client::builder()
            .timeout(Duration::from_secs(120))
            .redirect(reqwest::redirect::Policy::none())
            .build()?,
        full_access: options.full_access,
    };

    println!("GBRAIN Link host {}", local_addr);
    println!("Identity: {}", state.identity.fingerprint()?);
    println!("Upstream: {}", state.upstream);
    println!(
        "Remote tool access: {}",
        if state.full_access {
            "full"
        } else {
            "agent-safe"
        }
    );
    println!(
        "Pairing window: {} seconds",
        options.pairing_window.as_secs()
    );
    if state.auto_approve_pairing {
        eprintln!("WARNING: automatic pairing approval is enabled");
    }

    let connection_slots = Arc::new(Semaphore::new(64));
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, peer) = accepted?;
                let permit = match connection_slots.clone().try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => {
                        eprintln!("Rejected {peer}: connection limit reached");
                        continue;
                    }
                };
                let state = state.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    match tokio::time::timeout(
                        Duration::from_secs(180),
                        handle_host_connection(stream, peer, state),
                    ).await {
                        Ok(Ok(())) => {}
                        Ok(Err(error)) => eprintln!("Connection from {peer} failed: {error:#}"),
                        Err(_) => eprintln!("Connection from {peer} timed out"),
                    }
                });
            }
            _ = tokio::signal::ctrl_c() => {
                println!("Shutting down GBRAIN Link host");
                break;
            }
        }
    }
    Ok(())
}

async fn handle_host_connection(
    mut stream: TcpStream,
    peer: SocketAddr,
    state: HostState,
) -> Result<()> {
    let private = state.identity.private_key()?;
    let (mut noise, client_public, handshake_hash) =
        responder_handshake(&mut stream, &private).await?;
    let hello: ClientHello = recv_secure(&mut stream, &mut noise).await?;
    if hello.version != PROTOCOL_VERSION {
        send_secure(
            &mut stream,
            &mut noise,
            &ServerHello::Error {
                message: format!("unsupported protocol version {}", hello.version),
            },
        )
        .await?;
        return Ok(());
    }

    let trusted = state
        .trusted_clients
        .lock()
        .map_err(|_| anyhow::anyhow!("trust store lock poisoned"))?
        .contains(&client_public);

    if trusted {
        send_secure(
            &mut stream,
            &mut noise,
            &ServerHello::Ready {
                server_name: state.name.clone(),
            },
        )
        .await?;
    } else {
        if Instant::now() > state.pairing_deadline {
            send_secure(
                &mut stream,
                &mut noise,
                &ServerHello::Unauthorized {
                    message: "device is not trusted and the pairing window is closed".into(),
                },
            )
            .await?;
            return Ok(());
        }

        let code = short_auth_string(&handshake_hash);
        send_secure(
            &mut stream,
            &mut noise,
            &ServerHello::PairingRequired {
                server_name: state.name.clone(),
                code: code.clone(),
            },
        )
        .await?;

        let _prompt_guard = state.pairing_prompt.lock().await;
        let host_accepted = if state.auto_approve_pairing {
            true
        } else {
            prompt_confirmation(format!(
                "Pair device '{}' from {peer}? Verify code {code} on Ubuntu",
                hello.device_name
            ))
            .await?
        };
        let client_decision: PairDecision = recv_secure(&mut stream, &mut noise).await?;

        if !host_accepted || !client_decision.accepted {
            send_secure(
                &mut stream,
                &mut noise,
                &PairResult::Rejected {
                    message: "pairing was not confirmed on both devices".into(),
                },
            )
            .await?;
            return Ok(());
        }

        {
            let mut store = state
                .trusted_clients
                .lock()
                .map_err(|_| anyhow::anyhow!("trust store lock poisoned"))?;
            store.add(hello.device_name.clone(), &client_public);
            store.save(&state.trusted_clients_path)?;
        }
        send_secure(&mut stream, &mut noise, &PairResult::Paired).await?;
        println!(
            "Paired device '{}' ({})",
            hello.device_name,
            fingerprint(&client_public)
        );
    }

    let request: ProxyRequest = recv_secure(&mut stream, &mut noise).await?;
    let response = forward_request(&state, request).await;
    send_secure(&mut stream, &mut noise, &response).await?;
    Ok(())
}

async fn forward_request(state: &HostState, request: ProxyRequest) -> ProxyResponse {
    if !allowed_path(&request.path_and_query) {
        return ProxyResponse::error(403, "GBRAIN Link only exposes MCP and readiness endpoints");
    }
    if request.method != "GET" && request.method != "POST" && request.method != "HEAD" {
        return ProxyResponse::error(405, "method is not allowed by GBRAIN Link");
    }
    let method = match Method::from_bytes(request.method.as_bytes()) {
        Ok(method) => method,
        Err(_) => return ProxyResponse::error(400, "invalid HTTP method"),
    };
    let body = match request.body() {
        Ok(body) => body,
        Err(error) => return ProxyResponse::error(400, error.to_string()),
    };
    let request_json = serde_json::from_slice::<serde_json::Value>(&body).ok();
    if !state.full_access {
        if let Some(tool) = request_json.as_ref().and_then(first_denied_tool) {
            return mcp_denied_response(request_json.as_ref(), tool);
        }
    }
    let url = format!("{}{}", state.upstream, request.path_and_query);
    let mut outgoing = state.http.request(method, url).body(body);
    for (name, value) in request.headers {
        if !hop_by_hop_header(&name) {
            outgoing = outgoing.header(name, value);
        }
    }
    match outgoing.send().await {
        Ok(response) => {
            let status = response.status().as_u16();
            let headers = response
                .headers()
                .iter()
                .filter_map(|(name, value)| {
                    (!hop_by_hop_header(name.as_str()))
                        .then(|| {
                            value
                                .to_str()
                                .ok()
                                .map(|value| (name.to_string(), value.to_string()))
                        })
                        .flatten()
                })
                .collect();
            match response.bytes().await {
                Ok(body) if body.len() <= MAX_HTTP_BODY => {
                    let body = if !state.full_access {
                        filter_tool_discovery_response(
                            &request.path_and_query,
                            request_json.as_ref(),
                            &body,
                        )
                    } else {
                        body.to_vec()
                    };
                    ProxyResponse::new(status, headers, &body)
                }
                Ok(_) => ProxyResponse::error(502, "upstream response is too large"),
                Err(error) => {
                    ProxyResponse::error(502, format!("failed to read upstream: {error}"))
                }
            }
        }
        Err(error) => ProxyResponse::error(502, format!("GBRAIN upstream failed: {error}")),
    }
}

pub async fn run_client(options: ClientOptions) -> Result<()> {
    let identity = Identity::load_or_create(&options.state_paths)?;
    let trusted_path = options.state_paths.trusted_servers_path();
    let trusted_servers = Arc::new(Mutex::new(TrustStore::load(&trusted_path)?));
    let state = ClientState {
        target: options.target,
        identity,
        trusted_servers,
        trusted_servers_path: trusted_path,
        name: options.name,
        auto_approve_pairing: options.auto_approve_pairing,
    };

    let ready = exchange(
        &state,
        ProxyRequest::new("GET".into(), "/ready".into(), vec![], &[]),
    )
    .await
    .context("initial GBRAIN readiness check failed")?;
    if !(200..300).contains(&ready.status) {
        bail!(
            "remote GBRAIN readiness returned {}: {}",
            ready.status,
            String::from_utf8_lossy(&ready.body()?)
        );
    }

    let listener = TcpListener::bind(options.listen)
        .await
        .with_context(|| format!("failed to listen on {}", options.listen))?;
    let address = listener.local_addr()?;
    println!("Connected securely to {}", options.target);
    println!("Local MCP: http://{address}/mcp");
    println!("Configure your Ubuntu agent to use http://{address}/mcp");

    axum::serve(
        listener,
        Router::new()
            .fallback(any(client_proxy_handler))
            .with_state(state),
    )
    .with_graceful_shutdown(async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await?;
    Ok(())
}

async fn client_proxy_handler(
    State(state): State<ClientState>,
    OriginalUri(uri): OriginalUri,
    request: Request,
) -> Response {
    match build_proxy_request(
        uri.path_and_query()
            .map(|value| value.as_str())
            .unwrap_or(uri.path()),
        request,
    )
    .await
    {
        Ok(proxy_request) => match exchange(&state, proxy_request).await {
            Ok(proxy_response) => response_from_proxy(proxy_response),
            Err(error) => plain_response(
                StatusCode::BAD_GATEWAY,
                format!("GBRAIN Link failed: {error:#}"),
            ),
        },
        Err(error) => plain_response(StatusCode::BAD_REQUEST, error.to_string()),
    }
}

async fn build_proxy_request(path_and_query: &str, request: Request) -> Result<ProxyRequest> {
    let method = request.method().to_string();
    let headers = request
        .headers()
        .iter()
        .filter_map(|(name, value)| {
            (!hop_by_hop_header(name.as_str()))
                .then(|| {
                    value
                        .to_str()
                        .ok()
                        .map(|value| (name.to_string(), value.to_string()))
                })
                .flatten()
        })
        .collect();
    let body = to_bytes(request.into_body(), MAX_HTTP_BODY).await?;
    Ok(ProxyRequest::new(
        method,
        path_and_query.to_string(),
        headers,
        &body,
    ))
}

async fn exchange(state: &ClientState, request: ProxyRequest) -> Result<ProxyResponse> {
    tokio::time::timeout(Duration::from_secs(180), exchange_inner(state, request))
        .await
        .context("GBRAIN Link exchange timed out")?
}

async fn exchange_inner(state: &ClientState, request: ProxyRequest) -> Result<ProxyResponse> {
    let mut stream = TcpStream::connect(state.target)
        .await
        .with_context(|| format!("could not connect to {}", state.target))?;
    let private = state.identity.private_key()?;
    let (mut noise, server_public, handshake_hash) =
        initiator_handshake(&mut stream, &private).await?;
    let was_trusted = state
        .trusted_servers
        .lock()
        .map_err(|_| anyhow::anyhow!("trust store lock poisoned"))?
        .contains(&server_public);

    send_secure(
        &mut stream,
        &mut noise,
        &ClientHello {
            version: PROTOCOL_VERSION,
            device_name: state.name.clone(),
        },
    )
    .await?;

    let hello: ServerHello = recv_secure(&mut stream, &mut noise).await?;
    match hello {
        ServerHello::Ready { .. } => {
            if !was_trusted {
                bail!("server skipped pairing but its identity is not trusted locally");
            }
        }
        ServerHello::PairingRequired { server_name, code } => {
            if was_trusted {
                bail!("trusted server unexpectedly requested pairing");
            }
            let local_code = short_auth_string(&handshake_hash);
            if code != local_code {
                bail!("pairing code mismatch; possible man-in-the-middle attack");
            }
            let accepted = if state.auto_approve_pairing {
                true
            } else {
                prompt_confirmation(format!(
                    "Pair with '{server_name}'? Verify code {local_code} on the Mac"
                ))
                .await?
            };
            send_secure(&mut stream, &mut noise, &PairDecision { accepted }).await?;
            let result: PairResult = recv_secure(&mut stream, &mut noise).await?;
            match result {
                PairResult::Paired if accepted => {
                    let mut store = state
                        .trusted_servers
                        .lock()
                        .map_err(|_| anyhow::anyhow!("trust store lock poisoned"))?;
                    store.add(server_name, &server_public);
                    store.save(&state.trusted_servers_path)?;
                }
                PairResult::Paired => bail!("server paired a device after local rejection"),
                PairResult::Rejected { message } => bail!("pairing rejected: {message}"),
            }
        }
        ServerHello::Unauthorized { message } => bail!("unauthorized: {message}"),
        ServerHello::Error { message } => bail!("remote protocol error: {message}"),
    }

    send_secure(&mut stream, &mut noise, &request).await?;
    recv_secure(&mut stream, &mut noise).await
}

fn response_from_proxy(proxy: ProxyResponse) -> Response {
    let status = StatusCode::from_u16(proxy.status).unwrap_or(StatusCode::BAD_GATEWAY);
    let body = match proxy.body() {
        Ok(body) => body,
        Err(error) => return plain_response(StatusCode::BAD_GATEWAY, error.to_string()),
    };
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = status;
    for (name, value) in proxy.headers {
        if hop_by_hop_header(&name) {
            continue;
        }
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(&value),
        ) {
            response.headers_mut().append(name, value);
        }
    }
    response
}

fn plain_response(status: StatusCode, message: String) -> Response {
    let mut response = Response::new(Body::from(message));
    *response.status_mut() = status;
    response.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
}

fn allowed_path(path_and_query: &str) -> bool {
    let path = path_and_query.split('?').next().unwrap_or(path_and_query);
    matches!(path, "/mcp" | "/ready" | "/health" | "/capabilities")
}

fn first_denied_tool(value: &serde_json::Value) -> Option<&str> {
    match value {
        serde_json::Value::Array(items) => items.iter().find_map(first_denied_tool),
        serde_json::Value::Object(object) => {
            if object.get("method").and_then(|value| value.as_str()) != Some("tools/call") {
                return None;
            }
            let name = object.get("params")?.get("name")?.as_str()?;
            (!agent_safe_tool(name)).then_some(name)
        }
        _ => None,
    }
}

fn agent_safe_tool(name: &str) -> bool {
    !(name.starts_with("vault_")
        || name.starts_with("task_autopilot_")
        || name.starts_with("team_autorun_")
        || name.starts_with("team_soul_worker_")
        || matches!(
            name,
            "team_run"
                | "sandbox_clone"
                | "mcp_tool_invoke"
                | "mcp_server_add"
                | "mcp_server_remove"
                | "mcp_server_set_enabled"
                | "mcp_server_discover_tools"
                | "gbrain_skill_delete"
                | "memory_purge_decayed"
                | "memory_semantic_dedup"
                | "knowledge_distill"
                | "task_routing_profiles_set"
                | "task_routing_vbrl_set"
                | "gbrain_agent_soul_set"
                | "gbrain_agent_soul_rollback"
                | "gbrain_agent_soul_seed_defaults"
        ))
}

fn mcp_denied_response(request_json: Option<&serde_json::Value>, tool: &str) -> ProxyResponse {
    let id = request_json
        .and_then(|value| value.get("id"))
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    let payload = serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": -32001,
            "message": format!("tool '{tool}' is blocked by GBRAIN Link agent-safe policy; restart the host with --access full only if you trust the client with secrets and command execution")
        }
    });
    ProxyResponse::new(
        200,
        vec![("content-type".into(), "application/json".into())],
        &serde_json::to_vec(&payload).unwrap_or_default(),
    )
}

fn filter_tool_discovery_response(
    path_and_query: &str,
    request_json: Option<&serde_json::Value>,
    body: &[u8],
) -> Vec<u8> {
    let is_tools_list = request_json
        .and_then(|value| value.get("method"))
        .and_then(|value| value.as_str())
        == Some("tools/list");
    let is_capabilities = path_and_query.split('?').next() == Some("/capabilities");
    if !is_tools_list && !is_capabilities {
        return body.to_vec();
    }
    let Ok(mut json) = serde_json::from_slice::<serde_json::Value>(body) else {
        return body.to_vec();
    };
    let tools = if is_tools_list {
        json.get_mut("result")
            .and_then(|result| result.get_mut("tools"))
    } else {
        json.get_mut("tools")
    };
    if let Some(serde_json::Value::Array(tools)) = tools {
        tools.retain(|tool| {
            tool.get("name")
                .and_then(|name| name.as_str())
                .map(agent_safe_tool)
                .unwrap_or(false)
        });
    }
    serde_json::to_vec(&json).unwrap_or_else(|_| body.to_vec())
}

fn hop_by_hop_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "host"
            | "content-length"
    )
}

async fn prompt_confirmation(prompt: String) -> Result<bool> {
    tokio::task::spawn_blocking(move || {
        print!("{prompt} [y/N]: ");
        io::stdout().flush()?;
        let mut answer = String::new();
        io::stdin().read_line(&mut answer)?;
        Ok(matches!(
            answer.trim().to_ascii_lowercase().as_str(),
            "y" | "yes"
        ))
    })
    .await?
}

pub fn list_devices(
    paths: &StatePaths,
    side: DeviceSide,
) -> Result<Vec<crate::state::TrustedDevice>> {
    let path = match side {
        DeviceSide::Clients => paths.trusted_clients_path(),
        DeviceSide::Servers => paths.trusted_servers_path(),
    };
    Ok(TrustStore::load(&path)?.devices)
}

pub fn revoke_device(paths: &StatePaths, side: DeviceSide, prefix: &str) -> Result<usize> {
    let path = match side {
        DeviceSide::Clients => paths.trusted_clients_path(),
        DeviceSide::Servers => paths.trusted_servers_path(),
    };
    let mut store = TrustStore::load(&path)?;
    let revoked = store.revoke(prefix);
    if revoked > 0 {
        store.save(&path)?;
    }
    Ok(revoked)
}

#[derive(Clone, Copy, Debug)]
pub enum DeviceSide {
    Clients,
    Servers,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_expected_gbrain_endpoints_are_exposed() {
        assert!(allowed_path("/mcp"));
        assert!(allowed_path("/mcp?session=1"));
        assert!(allowed_path("/ready"));
        assert!(!allowed_path("/vault/get"));
        assert!(!allowed_path("/mcp/extra"));
        assert!(!allowed_path("http://attacker.test/mcp"));
    }

    #[test]
    fn agent_safe_policy_blocks_secrets_and_execution_but_keeps_memory_and_tasks() {
        assert!(agent_safe_tool("gbrain_recall"));
        assert!(agent_safe_tool("gbrain_learn"));
        assert!(agent_safe_tool("task_start"));
        assert!(agent_safe_tool("task_done"));
        assert!(!agent_safe_tool("vault_get"));
        assert!(!agent_safe_tool("task_autopilot_once"));
        assert!(!agent_safe_tool("mcp_tool_invoke"));
    }
}
