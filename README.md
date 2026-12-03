> [!WARNING]
> **Superseded by [`homeberry-sync`](https://github.com/homeberry-app/homeberry-sync).**
>
> This repository has been archived. All active development for Homeberry's end-to-end encrypted sync protocol, CRDT engine, zero-knowledge relay, and live `PresenceHub` now lives in **[homeberry-app/homeberry-sync](https://github.com/homeberry-app/homeberry-sync)**.

# Homeberry Relay

Open-source (MIT) zero-knowledge TLS 1.3 rendezvous relay for **Homeberry Hub**. Independently buildable with Cargo — no Homeberry application source, accounts, document engine, or private dependencies are required.

Homeberry Relay connects an outbound household **Homeberry Hub** connector to an authorized Homeberry client over raw TCP + outer TLS 1.3 (`PRLY0001`). Homeberry runs its existing certificate-pinned Hub TLS session **inside** this stream, and all notes/backups are end-to-end encrypted inside that. The relay never holds decryption keys, never terminates inner Hub TLS, and stores only opaque route IDs and SHA-256 token hashes.

> **Compatibility note:** The compiled binary and Cargo package retain the `prism-relay` identifier for wire and operational compatibility.

## Deploy on Railway (Managed or Self-Hosted)

Homeberry Relay is built to run on Railway out of the box with `serve-managed`:

1. Create a Railway service from this repository (uses [`Dockerfile`](Dockerfile) and [`railway.json`](railway.json)).
2. Attach a persistent **Volume** mounted at `/data` (stores auto-generated TLS identity and hash-only `routes.json`).
3. Enable a **Public Domain** on HTTP port `8080` (serves `/health` and `/v1/routes` enrollment) and a **TCP Proxy** on port `8443` (serves raw `PRLY0001` TLS 1.3 streams). Railway automatically injects `RAILWAY_TCP_PROXY_DOMAIN` and `RAILWAY_TCP_PROXY_PORT`.
4. Optional environment variables:
   - `RELAY_ENROLLMENT_TOKEN` — require a bearer token on `POST /v1/routes` (recommended for private self-hosted relays).
   - `RELAY_ADMIN_TOKEN` — bearer token allowed to revoke any route via `DELETE /v1/routes/{id}`.
   - `RELAY_PUBLIC_HOST` / `RELAY_PUBLIC_PORT` — override public host/port (defaults to `RAILWAY_TCP_PROXY_DOMAIN` / `RAILWAY_TCP_PROXY_PORT`).
   - `RELAY_TLS_CERT` / `RELAY_TLS_KEY` — optional custom PEM certificate/key (if omitted, `homeberry-relay` auto-generates a persistent ECDSA leaf certificate for `RELAY_PUBLIC_HOST` and returns it to enrolling Hubs for exact pinning).
   - `RELAY_MAX_ROUTES` (default `4096`), `RELAY_MAX_CONNECTIONS` (default `4096`).

Paste your relay's HTTPS URL (and optional enrollment token) directly into **Homeberry Hub → Settings → Remote Access**.

## Self-Host with Docker

```sh
docker build -t homeberry-relay .
docker run -d --name homeberry-relay \
  -p 8080:8080 -p 8443:8443 \
  -v homeberry-relay-data:/data \
  -e RELAY_PUBLIC_HOST=relay.example.com \
  -e RELAY_PUBLIC_PORT=8443 \
  -e RELAY_ENROLLMENT_TOKEN=choose-a-strong-secret \
  homeberry-relay
```

## Static-Config Mode (Classic CLI)

One executable still supports static file configuration with zero HTTP API:

```sh
prism-relay serve /absolute/path/server.json
prism-relay connect /absolute/path/connector.json
prism-relay bridge /absolute/path/client.json
```

See [`PROTOCOL.md`](PROTOCOL.md) and [`SECURITY.md`](SECURITY.md) for the wire specification, bounds, and threat model.

## Build and Verify

```sh
cargo build --release --locked
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo fmt --check
```

Licensed under the [MIT License](LICENSE).
