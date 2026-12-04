#![forbid(unsafe_code)]

mod commands;
mod daemon;
mod init_wizard;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};

#[derive(Debug, Parser)]
#[command(
    name = "aegisd",
    version,
    about = "Self-healing server & log anomaly monitor"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Interactive setup wizard to generate config.toml and systemd unit
    Init {
        #[arg(long, default_value = "config.toml")]
        output: PathBuf,
        #[arg(long)]
        non_interactive: bool,
    },
    /// Validate configuration file syntax, constraints, and optional connectivity
    CheckConfig {
        #[arg(default_value = "config.toml")]
        path: PathBuf,
        #[arg(long)]
        check_live: bool,
    },
    /// Run the monitoring and self-healing daemon
    Run {
        #[arg(long, short, default_value = "/etc/aegisd/config.toml")]
        config: PathBuf,
        #[arg(long)]
        dry_run: bool,
        /// Optional address to also serve the embedded Web Dashboard (e.g. 127.0.0.1:3000)
        #[arg(long)]
        web_bind: Option<SocketAddr>,
    },
    /// Temporarily suppress alerts during deploys or maintenance
    Snooze {
        /// Duration such as 20m, 1h, 30s
        duration: String,
        #[arg(long, default_value = "*")]
        target: String,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long, short, default_value = "/etc/aegisd/config.toml")]
        config: PathBuf,
    },
    /// Show monitor status, learned templates, active incidents, and RSS
    Status {
        #[arg(long, short, default_value = "/etc/aegisd/config.toml")]
        config: PathBuf,
    },
    /// Inspect or export recorded incidents and forensic bundles
    Incidents {
        #[command(subcommand)]
        action: IncidentsCommand,
        #[arg(long, short, global = true, default_value = "/etc/aegisd/config.toml")]
        config: PathBuf,
    },
    /// Launch live terminal dashboard reading SQLite WAL
    Tui {
        #[arg(long, short, default_value = "/etc/aegisd/config.toml")]
        config: PathBuf,
    },
    /// Launch embedded real-time Web Dashboard reading SQLite WAL
    Web {
        #[arg(long, short, default_value = "/etc/aegisd/config.toml")]
        config: PathBuf,
        #[arg(long, default_value = "127.0.0.1:3000")]
        bind: SocketAddr,
        /// Optional env var holding a bearer token to protect API endpoints
        #[arg(long)]
        auth_token_env: Option<String>,
    },
    /// Run read-only MCP server over stdio for AI root-cause investigation
    McpServe {
        #[arg(long, short, default_value = "/etc/aegisd/config.toml")]
        config: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
pub enum IncidentsCommand {
    List {
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    Show {
        id: String,
    },
    Export {
        id: String,
        #[arg(long, value_enum, default_value_t = ExportFormat::Md)]
        format: ExportFormat,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ExportFormat {
    Md,
    Json,
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    match run_cli(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run_cli(cli: Cli) -> aegis_core::Result<()> {
    match cli.command {
        Command::Init {
            output,
            non_interactive,
        } => init_wizard::run_init_wizard(&output, non_interactive).await,
        Command::CheckConfig { path, check_live } => {
            commands::cmd_check_config(&path, check_live).await
        }
        Command::Run {
            config,
            dry_run,
            web_bind,
        } => {
            let cfg = aegis_core::AegisConfig::from_file(&config)?;
            daemon::run_daemon(cfg, dry_run, web_bind).await
        }
        Command::Snooze {
            duration,
            target,
            reason,
            config,
        } => commands::cmd_snooze(&config, &duration, &target, reason.as_deref()),
        Command::Status { config } => commands::cmd_status(&config),
        Command::Incidents { action, config } => commands::cmd_incidents(&config, action),
        Command::Tui { config } => {
            let cfg = aegis_core::AegisConfig::from_file(&config)?;
            aegis_tui::run_tui(cfg).await
        }
        Command::Web {
            config,
            bind,
            auth_token_env,
        } => {
            let cfg = aegis_core::AegisConfig::from_file(&config)?;
            let token = match auth_token_env {
                Some(env_name) => {
                    let val = std::env::var(&env_name).map_err(|_| {
                        aegis_core::AegisError::Config(format!(
                            "web auth token env var '{env_name}' is not set"
                        ))
                    })?;
                    Some(val)
                }
                None => None,
            };
            aegis_web::serve_web(cfg, bind, token).await
        }
        Command::McpServe { config } => {
            let cfg = aegis_core::AegisConfig::from_file(&config)?;
            serve_mcp(cfg).await
        }
    }
}

#[cfg(feature = "mcp")]
async fn serve_mcp(cfg: aegis_core::AegisConfig) -> aegis_core::Result<()> {
    aegis_mcp::serve_stdio(cfg.general.node_name, &cfg.general.db_path).await
}

#[cfg(not(feature = "mcp"))]
async fn serve_mcp(_cfg: aegis_core::AegisConfig) -> aegis_core::Result<()> {
    Err(aegis_core::AegisError::Config(
        "aegisd was compiled without the `mcp` feature enabled".into(),
    ))
}
