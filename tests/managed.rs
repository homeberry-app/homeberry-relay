use prism_relay::{
    CLIENT, HUB, Limits, MATCHED, PeerSettings, READY, Relay, client_tls_from_pem, encode_hex,
    managed::{
        ManagedConfig, ManagedState, ensure_tls_identity, load_persisted_routes, managed_router,
    },
    open, token_hash,
};
use std::sync::Arc;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

async fn http_request(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> (u16, String) {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let payload = body.unwrap_or("");
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if body.is_some() {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", payload.len()));
    }
    req.push_str("\r\n");
    req.push_str(payload);
    stream.write_all(req.as_bytes()).await.unwrap();

    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    let (head, body) = response.split_once("\r\n\r\n").unwrap();
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, body.to_owned())
}

#[tokio::test]
async fn managed_dynamic_enrollment_live_exchange_persistence_and_revocation() {
    let dir = tempfile::tempdir().unwrap();
    let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay_listener.local_addr().unwrap();
    let api_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = api_listener.local_addr().unwrap();

    let cfg = ManagedConfig {
        relay_listen: relay_addr,
        api_listen: api_addr,
        public_host: "localhost".to_owned(),
        public_port: relay_addr.port(),
        data_dir: dir.path().to_path_buf(),
        tls_cert: None,
        tls_key: None,
        enrollment_token: Some("secret-enroll-key".to_owned()),
        admin_token: Some("secret-admin-key".to_owned()),
        max_routes: 16,
        max_connections: 64,
        admissions_per_second: 64,
    };

    let identity = ensure_tls_identity(&cfg.data_dir, &cfg.public_host, None, None).unwrap();
    assert!(identity.trusted_certificate.is_some());

    let relay = Relay::new_dynamic(Vec::new(), Limits::default(), cfg.max_routes).unwrap();
    let state = ManagedState::new(Arc::clone(&relay), &cfg, &identity);

    let relay_task = tokio::spawn({
        let relay = Arc::clone(&relay);
        let tls = identity.server_config.clone();
        async move {
            let _ = relay.serve(relay_listener, tls).await;
        }
    });
    let api_task = tokio::spawn(async move {
        let _ = axum::serve(api_listener, managed_router(state)).await;
    });

    // 1. Health check reports live metadata and enrollment protection
    let (status, body) = http_request(api_addr, "GET", "/health", &[], None).await;
    assert_eq!(status, 200);
    let health: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(health["ok"], true);
    assert_eq!(health["protocol"], "PRLY0001");
    assert_eq!(health["enrollment_protected"], true);
    assert_eq!(health["routes"], 0);

    let route_id = encode_hex(&[0xaa; 32]);
    let hub_token_bytes = [0xbb; 32];
    let client_token_bytes = [0xcc; 32];
    let hub_token = encode_hex(&hub_token_bytes);
    let client_token = encode_hex(&client_token_bytes);
    let register_body = serde_json::json!({
        "id": route_id,
        "hub_token_sha256": encode_hex(&token_hash(&hub_token_bytes)),
        "client_token_sha256": encode_hex(&token_hash(&client_token_bytes)),
    })
    .to_string();

    // 2. Unauthorized enrollment is rejected
    let (status, _) = http_request(api_addr, "POST", "/v1/routes", &[], Some(&register_body)).await;
    assert_eq!(status, 401);

    // 3. Authorized hash-only enrollment succeeds and returns pinned cert
    let (status, body) = http_request(
        api_addr,
        "POST",
        "/v1/routes",
        &[("Authorization", "Bearer secret-enroll-key")],
        Some(&register_body),
    )
    .await;
    assert_eq!(status, 201);
    let enrolled: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(enrolled["ok"], true);
    let cert_pem = enrolled["certificate_pem"].as_str().unwrap();
    assert!(cert_pem.contains("BEGIN CERTIFICATE"));
    assert!(enrolled["trusted_certificate"].as_str().is_some());

    // 4. Duplicate route ID cannot be hijacked
    let (status, _) = http_request(
        api_addr,
        "POST",
        "/v1/routes",
        &[("Authorization", "Bearer secret-enroll-key")],
        Some(&register_body),
    )
    .await;
    assert_eq!(status, 409);

    // 5. Persisted to disk immediately with only hashes
    let persisted = load_persisted_routes(dir.path()).unwrap();
    assert_eq!(persisted.len(), 1);
    assert_eq!(persisted[0].id, route_id);

    // 6. Live PRLY0001 TLS 1.3 data exchange works immediately without server restart
    let tls = client_tls_from_pem(Some(cert_pem)).unwrap();
    let hub_settings = PeerSettings {
        relay: relay_addr.to_string(),
        server_name: "localhost".to_owned(),
        ca_certificate: None,
        route: route_id.clone(),
        token: hub_token.clone(),
        local: "127.0.0.1:8789".parse().unwrap(),
    };
    let client_settings = PeerSettings {
        token: client_token.clone(),
        ..hub_settings.clone()
    };

    let mut hub_stream = open(&hub_settings, HUB, tls.clone()).await.unwrap();
    let client_task = tokio::spawn({
        let tls = tls.clone();
        async move {
            let mut peer = open(&client_settings, CLIENT, tls).await.unwrap();
            peer.write_all(b"ping").await.unwrap();
            let mut buf = [0u8; 4];
            peer.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"pong");
        }
    });
    assert_eq!(hub_stream.read_u8().await.unwrap(), MATCHED);
    hub_stream.write_u8(READY).await.unwrap();
    let mut got = [0u8; 4];
    hub_stream.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"ping");
    hub_stream.write_all(b"pong").await.unwrap();
    client_task.await.unwrap();

    // 7. Revoking with wrong token fails; revoking with hub token succeeds
    let revoke_path = format!("/v1/routes/{route_id}");
    let (status, _) = http_request(
        api_addr,
        "DELETE",
        &revoke_path,
        &[("X-Relay-Hub-Token", &client_token)],
        None,
    )
    .await;
    assert_eq!(status, 401);

    let (status, _) = http_request(
        api_addr,
        "DELETE",
        &revoke_path,
        &[("X-Relay-Hub-Token", &hub_token)],
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(load_persisted_routes(dir.path()).unwrap().len(), 0);

    // 8. Revoked route is immediately rejected on TLS handshake
    assert!(open(&hub_settings, HUB, tls).await.is_err());

    relay_task.abort();
    api_task.abort();
}
