#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use aegis_core::AegisConfig;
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
    /// Validate configuration file syntax and constraints
    CheckConfig {
        #[arg(default_value = "config.toml")]
        path: PathBuf,
    },
    /// Run the monitoring and self-healing daemon
    Run {
        #[arg(long, short, default_value = "/etc/aegisd/config.toml")]
        config: PathBuf,
        #[arg(long)]
        dry_run: bool,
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
        #[arg(long, short, default_value = "/etc/aegisd/config.toml")]
        config: PathBuf,
    },
    /// Launch live terminal dashboard reading SQLite WAL
    Tui {
        #[arg(long, short, default_value = "/etc/aegisd/config.toml")]
        config: PathBuf,
    },
    /// Run read-only MCP server over stdio for AI root-cause investigation
    McpServe {
        #[arg(long, short, default_value = "/etc/aegisd/config.toml")]
        config: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum IncidentsCommand {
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
enum ExportFormat {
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
        Command::CheckConfig { path } => {
            let cfg = AegisConfig::from_file(&path)?;
            println!(
                "Configuration OK: node='{}', files={}, http_checks={}, playbooks={}, dry_run={}",
                cfg.general.node_name,
                cfg.sources.files.len(),
                cfg.sources.http_checks.len(),
                cfg.playbooks.len(),
                cfg.general.dry_run,
            );
            Ok(())
        }
        // UNIMPLEMENTED (Fase 3): daemon runtime, init wizard, snooze, status, incidents
        Command::Init { .. }
        | Command::Run { .. }
        | Command::Snooze { .. }
        | Command::Status { .. }
        | Command::Incidents { .. } => Err(aegis_core::AegisError::Config(
            "command not yet implemented in Phase 0".into(),
        )),
        // UNIMPLEMENTED (Fase 4): live TUI and MCP server
        Command::Tui { .. } | Command::McpServe { .. } => Err(aegis_core::AegisError::Config(
            "command not yet implemented in Phase 0".into(),
        )),
    }
}
