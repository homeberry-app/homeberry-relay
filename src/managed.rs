use crate::{Limits, Relay, Result, RouteConfig, RouteError, hex32, server_tls};
use axum::{
    Json, Router,
    extract::{Path as AxumPath, State},
    http::{HeaderMap, StatusCode},
    routing::{delete, get, post},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, pem::PemObject},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;

#[derive(Clone, Debug)]
pub struct ManagedConfig {
    pub relay_listen: SocketAddr,
    pub api_listen: SocketAddr,
    pub public_host: String,
    pub public_port: u16,
    pub data_dir: PathBuf,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    pub enrollment_token: Option<String>,
    pub admin_token: Option<String>,
    pub max_routes: usize,
    pub max_connections: usize,
    pub admissions_per_second: usize,
}

impl ManagedConfig {
    pub fn from_env() -> Result<Self> {
        let relay_listen: SocketAddr = std::env::var("RELAY_LISTEN")
            .unwrap_or_else(|_| "0.0.0.0:8443".to_owned())
            .parse()?;
        let api_port: u16 = std::env::var("PORT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(8080);
        let api_listen: SocketAddr = std::env::var("RELAY_API_LISTEN")
            .unwrap_or_else(|_| format!("0.0.0.0:{api_port}"))
            .parse()?;

        let public_host = non_empty_env("RELAY_PUBLIC_HOST")
            .or_else(|| non_empty_env("RAILWAY_TCP_PROXY_DOMAIN"))
            .unwrap_or_else(|| "localhost".to_owned());
        let public_port: u16 = non_empty_env("RELAY_PUBLIC_PORT")
            .or_else(|| non_empty_env("RAILWAY_TCP_PROXY_PORT"))
            .and_then(|v| v.parse().ok())
            .unwrap_or(relay_listen.port());

        let data_dir = non_empty_env("RELAY_DATA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                if Path::new("/data").exists() {
                    PathBuf::from("/data")
                } else {
                    PathBuf::from("relay-data")
                }
            });

        let tls_cert = non_empty_env("RELAY_TLS_CERT").map(PathBuf::from);
        let tls_key = non_empty_env("RELAY_TLS_KEY").map(PathBuf::from);
        let enrollment_token = non_empty_env("RELAY_ENROLLMENT_TOKEN");
        let admin_token = non_empty_env("RELAY_ADMIN_TOKEN");
        let max_routes = non_empty_env("RELAY_MAX_ROUTES")
            .and_then(|v| v.parse().ok())
            .unwrap_or(4096);
        let max_connections = non_empty_env("RELAY_MAX_CONNECTIONS")
            .and_then(|v| v.parse().ok())
            .unwrap_or(4096);
        let admissions_per_second = non_empty_env("RELAY_ADMISSIONS_PER_SEC")
            .and_then(|v| v.parse().ok())
            .unwrap_or(256);

        Ok(Self {
            relay_listen,
            api_listen,
            public_host,
            public_port,
            data_dir,
            tls_cert,
            tls_key,
            enrollment_token,
            admin_token,
            max_routes,
            max_connections,
            admissions_per_second,
        })
    }

    pub fn relay_address(&self) -> String {
        if self.public_host.contains(':') {
            format!("[{}]:{}", self.public_host, self.public_port)
        } else {
            format!("{}:{}", self.public_host, self.public_port)
        }
    }

    pub fn relay_endpoint(&self) -> String {
        format!("https://{}", self.relay_address())
    }
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

pub struct TlsIdentity {
    pub server_config: Arc<ServerConfig>,
    pub certificate_pem: String,
    /// Base64 DER leaf certificate when auto-generated (self-pinned mode); `None` when WebPKI cert is provided.
    pub trusted_certificate: Option<String>,
}

pub fn ensure_tls_identity(
    data_dir: &Path,
    public_host: &str,
    custom_cert: Option<&Path>,
    custom_key: Option<&Path>,
) -> Result<TlsIdentity> {
    if let (Some(cert_path), Some(key_path)) = (custom_cert, custom_key) {
        let server_config = server_tls(cert_path, key_path)?;
        let certificate_pem = fs::read_to_string(cert_path)?;
        return Ok(TlsIdentity {
            server_config,
            certificate_pem,
            trusted_certificate: None,
        });
    }

    fs::create_dir_all(data_dir)?;
    let cert_path = data_dir.join("relay-tls.pem");
    let key_path = data_dir.join("relay-tls.key");
    let host_path = data_dir.join("relay-tls-host.txt");

    let existing_host = fs::read_to_string(&host_path)
        .ok()
        .map(|s| s.trim().to_owned());
    let needs_generation =
        !cert_path.exists() || !key_path.exists() || existing_host.as_deref() != Some(public_host);

    if needs_generation {
        let cert = rcgen::generate_simple_self_signed(vec![public_host.to_owned()])?;
        write_private_atomic(&cert_path, cert.cert.pem().as_bytes())?;
        write_private_atomic(&key_path, cert.signing_key.serialize_pem().as_bytes())?;
        write_private_atomic(&host_path, public_host.as_bytes())?;
    }

    let server_config = server_tls(&cert_path, &key_path)?;
    let certificate_pem = fs::read_to_string(&cert_path)?;
    let mut cursor = std::io::Cursor::new(certificate_pem.as_bytes());
    let leaf = CertificateDer::pem_reader_iter(&mut cursor)
        .next()
        .ok_or("missing relay leaf certificate")??;
    let trusted_certificate = Some(BASE64.encode(leaf.as_ref()));

    Ok(TlsIdentity {
        server_config,
        certificate_pem,
        trusted_certificate,
    })
}

pub fn load_persisted_routes(data_dir: &Path) -> Result<Vec<RouteConfig>> {
    let path = data_dir.join("routes.json");
    if !path.exists() {
        return Ok(Vec::new());
    }
    let bytes = fs::read(&path)?;
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    let routes: Vec<RouteConfig> = serde_json::from_slice(&bytes)?;
    Ok(routes)
}

pub fn persist_routes(data_dir: &Path, routes: &[RouteConfig]) -> Result<()> {
    fs::create_dir_all(data_dir)?;
    let path = data_dir.join("routes.json");
    let payload = serde_json::to_vec_pretty(routes)?;
    write_private_atomic(&path, &payload)
}

fn write_private_atomic(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    let mut file = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .mode(0o600)
                .open(&tmp)?
        }
        #[cfg(not(unix))]
        {
            fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&tmp)?
        }
    };
    file.write_all(data)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, path)?;
    Ok(())
}

struct RateLimiter {
    window: Instant,
    count: usize,
    limit: usize,
}

impl RateLimiter {
    fn new(limit: usize) -> Self {
        Self {
            window: Instant::now(),
            count: 0,
            limit,
        }
    }

    fn allow(&mut self) -> bool {
        if self.window.elapsed() >= Duration::from_secs(60) {
            self.window = Instant::now();
            self.count = 0;
        }
        if self.count >= self.limit {
            return false;
        }
        self.count += 1;
        true
    }
}

#[derive(Clone)]
pub struct ManagedState {
    pub relay: Arc<Relay>,
    pub data_dir: PathBuf,
    pub relay_address: String,
    pub server_name: String,
    pub relay_endpoint: String,
    pub certificate_pem: String,
    pub trusted_certificate: Option<String>,
    enrollment_hash: Option<[u8; 32]>,
    admin_hash: Option<[u8; 32]>,
    rate_limiter: Arc<Mutex<RateLimiter>>,
    persist_lock: Arc<Mutex<()>>,
}

impl ManagedState {
    pub fn new(relay: Arc<Relay>, config: &ManagedConfig, identity: &TlsIdentity) -> Self {
        Self {
            relay,
            data_dir: config.data_dir.clone(),
            relay_address: config.relay_address(),
            server_name: config.public_host.clone(),
            relay_endpoint: config.relay_endpoint(),
            certificate_pem: identity.certificate_pem.clone(),
            trusted_certificate: identity.trusted_certificate.clone(),
            enrollment_hash: config
                .enrollment_token
                .as_deref()
                .map(|t| Sha256::digest(t.as_bytes()).into()),
            admin_hash: config
                .admin_token
                .as_deref()
                .map(|t| Sha256::digest(t.as_bytes()).into()),
            rate_limiter: Arc::new(Mutex::new(RateLimiter::new(30))),
            persist_lock: Arc::new(Mutex::new(())),
        }
    }

    fn bearer_matches(headers: &HeaderMap, expected_hash: Option<[u8; 32]>) -> bool {
        let Some(expected) = expected_hash else {
            return false;
        };
        let Some(auth) = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
        else {
            return false;
        };
        let Some(token) = auth.strip_prefix("Bearer ") else {
            return false;
        };
        let actual: [u8; 32] = Sha256::digest(token.trim().as_bytes()).into();
        bool::from(actual.ct_eq(&expected))
    }

    fn save_routes(&self) -> Result<()> {
        let _guard = self.persist_lock.lock().unwrap();
        let snapshot = self.relay.snapshot_routes();
        persist_routes(&self.data_dir, &snapshot)
    }
}

#[derive(Serialize)]
struct HealthResponse {
    ok: bool,
    version: &'static str,
    protocol: &'static str,
    relay: String,
    server_name: String,
    endpoint: String,
    enrollment_protected: bool,
    routes: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterRouteRequest {
    id: String,
    hub_token_sha256: String,
    client_token_sha256: String,
}

#[derive(Serialize)]
struct RegisterRouteResponse {
    ok: bool,
    id: String,
    relay: String,
    server_name: String,
    endpoint: String,
    certificate_pem: String,
    trusted_certificate: Option<String>,
}

#[derive(Serialize)]
struct ErrorResponse {
    ok: bool,
    error: &'static str,
}

fn err_json(status: StatusCode, msg: &'static str) -> (StatusCode, Json<ErrorResponse>) {
    (
        status,
        Json(ErrorResponse {
            ok: false,
            error: msg,
        }),
    )
}

async fn handle_health(State(state): State<ManagedState>) -> Json<HealthResponse> {
    Json(HealthResponse {
        ok: true,
        version: env!("CARGO_PKG_VERSION"),
        protocol: "PRLY0001",
        relay: state.relay_address.clone(),
        server_name: state.server_name.clone(),
        endpoint: state.relay_endpoint.clone(),
        enrollment_protected: state.enrollment_hash.is_some(),
        routes: state.relay.route_count(),
    })
}

async fn handle_register_route(
    State(state): State<ManagedState>,
    headers: HeaderMap,
    Json(body): Json<RegisterRouteRequest>,
) -> std::result::Result<(StatusCode, Json<RegisterRouteResponse>), (StatusCode, Json<ErrorResponse>)>
{
    if state.enrollment_hash.is_some()
        && !ManagedState::bearer_matches(&headers, state.enrollment_hash)
        && !ManagedState::bearer_matches(&headers, state.admin_hash)
    {
        return Err(err_json(
            StatusCode::UNAUTHORIZED,
            "enrollment token required",
        ));
    }

    if !state.rate_limiter.lock().unwrap().allow() {
        return Err(err_json(
            StatusCode::TOO_MANY_REQUESTS,
            "too many route registrations; try again shortly",
        ));
    }

    let route = RouteConfig {
        id: body.id.clone(),
        hub_token_sha256: body.hub_token_sha256,
        client_token_sha256: body.client_token_sha256,
    };

    match state.relay.register_route(route) {
        Ok(()) => {
            if state.save_routes().is_err() {
                if let Ok(id_bytes) = hex32(&body.id) {
                    let _ = state.relay.revoke_route(&id_bytes, None, true);
                }
                return Err(err_json(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "could not persist route",
                ));
            }
            Ok((
                StatusCode::CREATED,
                Json(RegisterRouteResponse {
                    ok: true,
                    id: body.id,
                    relay: state.relay_address.clone(),
                    server_name: state.server_name.clone(),
                    endpoint: state.relay_endpoint.clone(),
                    certificate_pem: state.certificate_pem.clone(),
                    trusted_certificate: state.trusted_certificate.clone(),
                }),
            ))
        }
        Err(RouteError::Invalid) => Err(err_json(
            StatusCode::BAD_REQUEST,
            "invalid route identifier or token hashes",
        )),
        Err(RouteError::Duplicate) => Err(err_json(StatusCode::CONFLICT, "route already exists")),
        Err(RouteError::CapacityReached) => Err(err_json(
            StatusCode::SERVICE_UNAVAILABLE,
            "relay capacity reached",
        )),
        Err(RouteError::Unauthorized) => Err(err_json(StatusCode::UNAUTHORIZED, "unauthorized")),
    }
}

async fn handle_revoke_route(
    State(state): State<ManagedState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> std::result::Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<ErrorResponse>)> {
    let id_bytes = hex32(&id).map_err(|_| err_json(StatusCode::BAD_REQUEST, "invalid route id"))?;
    let is_admin = ManagedState::bearer_matches(&headers, state.admin_hash);
    let hub_token = headers
        .get("x-relay-hub-token")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| hex32(v.trim()).ok());

    match state
        .relay
        .revoke_route(&id_bytes, hub_token.as_ref(), is_admin)
    {
        Ok(true) => {
            let _ = state.save_routes();
            Ok((
                StatusCode::OK,
                Json(serde_json::json!({ "ok": true, "revoked": true })),
            ))
        }
        Ok(false) => Err(err_json(StatusCode::NOT_FOUND, "route not found")),
        Err(RouteError::Unauthorized) => Err(err_json(
            StatusCode::UNAUTHORIZED,
            "valid hub token or admin credential required",
        )),
        Err(_) => Err(err_json(StatusCode::BAD_REQUEST, "could not revoke route")),
    }
}

pub fn managed_router(state: ManagedState) -> Router {
    Router::new()
        .route("/health", get(handle_health))
        .route("/v1/routes", post(handle_register_route))
        .route("/v1/routes/{id}", delete(handle_revoke_route))
        .with_state(state)
}

pub async fn serve_managed(config: ManagedConfig) -> Result<()> {
    fs::create_dir_all(&config.data_dir)?;
    let identity = ensure_tls_identity(
        &config.data_dir,
        &config.public_host,
        config.tls_cert.as_deref(),
        config.tls_key.as_deref(),
    )?;
    let initial_routes = load_persisted_routes(&config.data_dir)?;
    let limits = Limits {
        connections: config.max_connections,
        admissions_per_second: config.admissions_per_second,
        ..Limits::default()
    };
    let relay = Relay::new_dynamic(initial_routes, limits, config.max_routes)?;
    let state = ManagedState::new(Arc::clone(&relay), &config, &identity);

    let relay_listener = TcpListener::bind(config.relay_listen).await?;
    let api_listener = TcpListener::bind(config.api_listen).await?;

    println!(
        "homeberry-relay v{} listening: tls={} api={} public={} routes={}",
        env!("CARGO_PKG_VERSION"),
        relay_listener.local_addr()?,
        api_listener.local_addr()?,
        config.relay_endpoint(),
        relay.route_count()
    );

    let app = managed_router(state);
    let relay_task = Arc::clone(&relay).serve(relay_listener, identity.server_config);
    let api_task = async move {
        axum::serve(api_listener, app)
            .await
            .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { Box::new(e) })
    };

    tokio::select! {
        res = relay_task => res,
        res = api_task => res,
    }
}
