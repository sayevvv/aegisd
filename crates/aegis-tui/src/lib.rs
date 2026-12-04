#![forbid(unsafe_code)]

pub mod app;
pub mod ui;

use std::io;
use std::sync::Arc;
use std::time::Duration;

use aegis_core::{AegisConfig, AegisError, Clock, Result, SystemClock};
use aegis_heal::{HealEngine, LiveActionExecutor};
use aegis_ingest::docker::connect_docker_negotiated;
use aegis_store::AegisStore;
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;

pub use app::{ActiveTab, TuiApp};

/// Launches the live terminal dashboard reading SQLite WAL concurrently with `aegisd run`.
pub async fn run_tui(config: AegisConfig) -> Result<()> {
    let store = AegisStore::open(&config.general.db_path)?;
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let docker = if config.sources.docker.enabled {
        connect_docker_negotiated(&config.sources.docker.socket)
            .await
            .ok()
    } else {
        None
    };
    let executor = Arc::new(LiveActionExecutor::new(docker.clone()));
    let heal_engine = Arc::new(HealEngine::new(
        config.clone(),
        store.clone(),
        Arc::clone(&clock),
        executor,
        docker,
        config.general.dry_run,
    ));

    let mut app = TuiApp::new(config.general.node_name.clone(), store, clock, heal_engine);
    app.refresh()?;

    enable_raw_mode().map_err(AegisError::Io)?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen).map_err(AegisError::Io)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend).map_err(AegisError::Io)?;

    let loop_res = run_event_loop(&mut terminal, &mut app).await;

    let _ = disable_raw_mode();
    let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen);
    let _ = terminal.show_cursor();

    loop_res
}

async fn run_event_loop(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    app: &mut TuiApp,
) -> Result<()> {
    let mut last_refresh = tokio::time::Instant::now();

    loop {
        terminal
            .draw(|frame| ui::render(frame, app))
            .map_err(AegisError::Io)?;

        if event::poll(Duration::from_millis(200)).map_err(AegisError::Io)?
            && let Event::Key(key) = event::read().map_err(AegisError::Io)?
            && key.kind == KeyEventKind::Press
        {
            if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
                break;
            }
            if app.handle_key(key.code).await? {
                break;
            }
        }

        if last_refresh.elapsed() >= Duration::from_secs(2) {
            let _ = app.refresh();
            last_refresh = tokio::time::Instant::now();
        }
    }
    Ok(())
}
