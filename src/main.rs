use prism_relay::*;
use std::{path::Path, sync::Arc};
use tokio::net::TcpListener;

#[tokio::main]
async fn main() {
    if let Err(err) = run().await {
        eprintln!(
            "Relay operation failed ({err}); inspect configuration, permissions and connectivity. No payloads or credentials are logged."
        );
        std::process::exit(1);
    }
}

async fn run() -> Result<()> {
    let args: Vec<_> = std::env::args().collect();
    let operation = async {
        if args.len() == 1
            && (std::env::var_os("RELAY_MANAGED").is_some()
                || std::env::var_os("RAILWAY_ENVIRONMENT").is_some())
        {
            let cfg = managed::ManagedConfig::from_env()?;
            return managed::serve_managed(cfg).await;
        }
        if args.len() == 2 && args[1] == "serve-managed" {
            let cfg = managed::ManagedConfig::from_env()?;
            return managed::serve_managed(cfg).await;
        }
        if args.len() != 3 {
            return Err(
                "usage: prism-relay serve-managed | serve|connect|bridge CONFIG_FILE".into(),
            );
        }
        match args[1].as_str() {
            "serve" => {
                let cfg: ServerSettings = read_settings(Path::new(&args[2]))?;
                let tls = server_tls(Path::new(&cfg.certificate), Path::new(&cfg.private_key))?;
                let relay = Relay::new(cfg.routes, Limits::default())?;
                let listener = TcpListener::bind(cfg.listen).await?;
                println!("listening {}", listener.local_addr()?);
                Arc::clone(&relay).serve(listener, tls).await
            }
            "connect" => connect_forever(read_settings(Path::new(&args[2]))?).await,
            "bridge" => {
                let cfg: PeerSettings = read_settings(Path::new(&args[2]))?;
                if !cfg.local.ip().is_loopback() {
                    return Err("bridge bind must be loopback".into());
                }
                let listener = TcpListener::bind(cfg.local).await?;
                println!("listening {}", listener.local_addr()?);
                bridge(cfg, listener).await
            }
            _ => Err("unknown command".into()),
        }
    };
    tokio::select! { result = operation => result, _ = tokio::signal::ctrl_c() => Ok(()) }
}
