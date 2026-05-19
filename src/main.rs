// CLI entry point: parses arguments, loads config, starts HTTP server.
use std::{net::SocketAddr, path::PathBuf};

use anyhow::Result;
use clap::Parser;
use privllm::{config::default_bind, http};
use tracing::info;

#[derive(Debug, Parser)]
#[command(
    author,
    version,
    about = "Self-hosted OpenAI-compatible AI privacy gateway"
)]
struct Cli {
    #[arg(long, default_value_t = default_bind())]
    bind: SocketAddr,

    #[arg(long)]
    config: Option<PathBuf>,

    #[arg(long)]
    print_redacted: bool,

    #[arg(long)]
    print_rewritten_prompts: bool,
}

#[tokio::main]
/// Bootstraps tracing, parses CLI args, loads config, and serves the HTTP router.
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let cli = Cli::parse();
    let config = privllm::config::AppConfig::load(cli.config.as_deref())?;
    let state = http::AppState::new(config, cli.print_redacted, cli.print_rewritten_prompts)?;
    let listener = tokio::net::TcpListener::bind(cli.bind).await?;
    info!(bind = %cli.bind, "privllm listening");
    axum::serve(listener, http::app(state))
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

/// Waits for Ctrl-C to trigger graceful server shutdown.
async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}
