use std::io;
use std::time::{Duration, Instant};

use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, List, ListItem, Paragraph, Row, Table, TableState};
use ratatui::{Frame, Terminal};

use tunway_core::adapter::TunnelStatus;
use tunway_core::ipc::{DaemonInfo, IpcMethod, IpcResult, ProfileSnapshot, RoutesPayload};
use tunway_core::policy::Actor;
use tunway_core::redactor::LogEntry;

use crate::client::IpcClient;

const REFRESH_INTERVAL: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BottomPane {
    Logs,
    Routes,
}

struct TuiState {
    daemon: Option<DaemonInfo>,
    profiles: Vec<ProfileSnapshot>,
    routes: Option<RoutesPayload>,
    logs: Vec<LogEntry>,
    selected: usize,
    bottom_pane: BottomPane,
    banner: String,
    daemon_error: Option<String>,
}

impl TuiState {
    fn new() -> Self {
        Self {
            daemon: None,
            profiles: Vec::new(),
            routes: None,
            logs: Vec::new(),
            selected: 0,
            bottom_pane: BottomPane::Logs,
            banner:
                "Keys: ↑/↓ select · c connect · d disconnect · r restart · tab logs/routes · q quit"
                    .to_string(),
            daemon_error: None,
        }
    }

    fn selected_profile_id(&self) -> Option<&str> {
        self.profiles.get(self.selected).map(|p| p.id.as_str())
    }

    fn select_next(&mut self) {
        if !self.profiles.is_empty() {
            self.selected = (self.selected + 1) % self.profiles.len();
        }
    }

    fn select_prev(&mut self) {
        if !self.profiles.is_empty() {
            self.selected = if self.selected == 0 {
                self.profiles.len() - 1
            } else {
                self.selected - 1
            };
        }
    }

    async fn refresh(&mut self, client: &IpcClient) {
        match client.send_as(Actor::Tui, IpcMethod::Ping).await {
            Ok(IpcResult::Pong(info)) => {
                self.daemon = Some(info);
                self.daemon_error = None;
            }
            Ok(_) => {}
            Err(err) => {
                self.daemon = None;
                self.daemon_error = Some(err.to_string());
                return;
            }
        }

        if let Ok(IpcResult::Profiles(profiles)) =
            client.send_as(Actor::Tui, IpcMethod::ListProfiles).await
        {
            self.profiles = profiles;
            if self.selected >= self.profiles.len() && !self.profiles.is_empty() {
                self.selected = self.profiles.len() - 1;
            }
        }

        if let Ok(IpcResult::Routes(routes)) =
            client.send_as(Actor::Tui, IpcMethod::ListRoutes).await
        {
            self.routes = Some(routes);
        }

        if let Some(id) = self.selected_profile_id().map(str::to_string)
            && let Ok(IpcResult::Logs(payload)) = client
                .send_as(
                    Actor::Tui,
                    IpcMethod::GetRedactedLogs {
                        profile_id: id,
                        lines: 40,
                    },
                )
                .await
        {
            self.logs = payload.entries;
        }
    }
}

/// Launches the interactive `ratatui` terminal dashboard connected to the local daemon.
pub async fn run_tui(client: &IpcClient) -> Result<()> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let result = run_loop(&mut terminal, client).await;

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;

    result
}

async fn run_loop(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    client: &IpcClient,
) -> Result<()> {
    let mut state = TuiState::new();
    state.refresh(client).await;
    let mut last_refresh = Instant::now();

    loop {
        terminal.draw(|frame| draw_ui(frame, &state))?;

        let timeout = REFRESH_INTERVAL
            .checked_sub(last_refresh.elapsed())
            .unwrap_or_else(|| Duration::from_millis(50));

        if event::poll(timeout)?
            && let Event::Key(key) = event::read()?
            && key.kind == KeyEventKind::Press
        {
            match key.code {
                KeyCode::Char('q') | KeyCode::Esc => break,
                KeyCode::Down | KeyCode::Char('j') => {
                    state.select_next();
                    state.refresh(client).await;
                    last_refresh = Instant::now();
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    state.select_prev();
                    state.refresh(client).await;
                    last_refresh = Instant::now();
                }
                KeyCode::Tab => {
                    state.bottom_pane = match state.bottom_pane {
                        BottomPane::Logs => BottomPane::Routes,
                        BottomPane::Routes => BottomPane::Logs,
                    };
                }
                KeyCode::Char('c') => {
                    if let Some(id) = state.selected_profile_id().map(str::to_string) {
                        state.banner = format!("Connecting {id}...");
                        terminal.draw(|frame| draw_ui(frame, &state))?;
                        match client
                            .send_as(
                                Actor::Tui,
                                IpcMethod::ConnectProfile {
                                    profile_id: id.clone(),
                                },
                            )
                            .await
                        {
                            Ok(_) => state.banner = format!("Connected {id}."),
                            Err(err) => state.banner = format!("Connect {id} failed: {err}"),
                        }
                        state.refresh(client).await;
                        last_refresh = Instant::now();
                    }
                }
                KeyCode::Char('d') => {
                    if let Some(id) = state.selected_profile_id().map(str::to_string) {
                        match client
                            .send_as(
                                Actor::Tui,
                                IpcMethod::DisconnectProfile {
                                    profile_id: id.clone(),
                                },
                            )
                            .await
                        {
                            Ok(_) => state.banner = format!("Disconnected {id}."),
                            Err(err) => state.banner = format!("Disconnect {id} failed: {err}"),
                        }
                        state.refresh(client).await;
                        last_refresh = Instant::now();
                    }
                }
                KeyCode::Char('r') => {
                    if let Some(id) = state.selected_profile_id().map(str::to_string) {
                        state.banner = format!("Restarting {id}...");
                        terminal.draw(|frame| draw_ui(frame, &state))?;
                        match client
                            .send_as(
                                Actor::Tui,
                                IpcMethod::RestartProfile {
                                    profile_id: id.clone(),
                                },
                            )
                            .await
                        {
                            Ok(_) => state.banner = format!("Restarted {id}."),
                            Err(err) => state.banner = format!("Restart {id} failed: {err}"),
                        }
                        state.refresh(client).await;
                        last_refresh = Instant::now();
                    }
                }
                _ => {}
            }
        }

        if last_refresh.elapsed() >= REFRESH_INTERVAL {
            state.refresh(client).await;
            last_refresh = Instant::now();
        }
    }

    Ok(())
}

fn draw_ui(frame: &mut Frame<'_>, state: &TuiState) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Percentage(48),
            Constraint::Min(8),
            Constraint::Length(2),
        ])
        .split(frame.area());

    // Header
    let header_text = match (&state.daemon, &state.daemon_error) {
        (Some(info), _) => format!(
            "tunway v{}  |  daemon pid {}  |  localhost only (127.0.0.1)  |  {} profiles",
            info.version, info.pid, info.profile_count
        ),
        (None, Some(err)) => format!("Daemon offline: {}", err.lines().next().unwrap_or(err)),
        (None, None) => "Connecting to local tunway daemon...".to_string(),
    };
    let header =
        Paragraph::new(header_text).block(Block::default().borders(Borders::ALL).title("tunway"));
    frame.render_widget(header, chunks[0]);

    // Tunnels table
    let rows: Vec<Row<'_>> = state
        .profiles
        .iter()
        .map(|p| {
            let status_color = match p.status {
                TunnelStatus::Healthy => Color::Green,
                TunnelStatus::Starting => Color::Yellow,
                TunnelStatus::Degraded => Color::Red,
                TunnelStatus::Stopped => Color::DarkGray,
            };
            let proxy = p.proxy_url.clone().unwrap_or_else(|| {
                format!("socks5h://127.0.0.1:{} (idle)", p.dedicated_socks_port)
            });
            let latency = p
                .latency_ms
                .map(|ms| format!("{ms} ms"))
                .unwrap_or_else(|| "-".to_string());
            Row::new(vec![
                Cell::from(p.id.clone()),
                Cell::from(p.kind.to_string()),
                Cell::from(Span::styled(
                    p.status.to_string(),
                    Style::default().fg(status_color),
                )),
                Cell::from(proxy),
                Cell::from(latency),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(18),
            Constraint::Length(14),
            Constraint::Length(11),
            Constraint::Min(28),
            Constraint::Length(10),
        ],
    )
    .header(
        Row::new(vec![
            "Profile",
            "Type",
            "Status",
            "Proxy (socks5h)",
            "Latency",
        ])
        .style(Style::default().add_modifier(Modifier::BOLD)),
    )
    .block(Block::default().borders(Borders::ALL).title("Tunnels"))
    .row_highlight_style(Style::default().add_modifier(Modifier::REVERSED));

    let mut table_state = TableState::default();
    if !state.profiles.is_empty() {
        table_state.select(Some(state.selected));
    }
    frame.render_stateful_widget(table, chunks[1], &mut table_state);

    // Bottom pane: Redacted logs or Routes
    match state.bottom_pane {
        BottomPane::Logs => {
            let title = match state.selected_profile_id() {
                Some(id) => format!("Redacted logs — {id} (Tab for routes)"),
                None => "Redacted logs (Tab for routes)".to_string(),
            };
            let items: Vec<ListItem<'_>> = if state.logs.is_empty() {
                vec![ListItem::new("No log entries recorded yet.")]
            } else {
                state
                    .logs
                    .iter()
                    .rev()
                    .take(25)
                    .rev()
                    .map(|entry| {
                        ListItem::new(Line::from(format!(
                            "{} [{:?}] {}",
                            entry.timestamp.format("%H:%M:%S"),
                            entry.stream,
                            entry.message
                        )))
                    })
                    .collect()
            };
            let list = List::new(items).block(Block::default().borders(Borders::ALL).title(title));
            frame.render_widget(list, chunks[2]);
        }
        BottomPane::Routes => {
            let mut items = Vec::new();
            if let Some(routes) = &state.routes {
                items.push(ListItem::new(format!(
                    "PAC URL: {}  |  Default: {}",
                    routes.pac_url, routes.default_outbound
                )));
                for rule in &routes.ephemeral_rules {
                    items.push(ListItem::new(format!(
                        "[temp {}] {} -> {} (expires {})",
                        rule.rule_id,
                        rule.match_expr,
                        rule.target_profile,
                        rule.expires_at.format("%H:%M UTC")
                    )));
                }
                for route in &routes.static_routes {
                    let mut patterns = route.match_domains.clone();
                    patterns.extend(route.match_cidrs.clone());
                    items.push(ListItem::new(format!(
                        "[p{}] {} -> {}",
                        route.priority,
                        patterns.join(", "),
                        route.target_profile
                    )));
                }
            } else {
                items.push(ListItem::new("No route data available."));
            }
            let list = List::new(items).block(
                Block::default()
                    .borders(Borders::ALL)
                    .title("Routes & PAC (Tab for logs)"),
            );
            frame.render_widget(list, chunks[2]);
        }
    }

    // Footer status bar
    let footer = Paragraph::new(state.banner.as_str()).style(Style::default().fg(Color::DarkGray));
    frame.render_widget(footer, chunks[3]);
}
