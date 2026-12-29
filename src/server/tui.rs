//! Optional ratatui operator dashboard for `toloo-server --tui`.

use std::io;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use crossterm::event::{self, Event, KeyCode};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph};

/// Live counters rendered by the operator dashboard.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DashboardStats {
    pub pool_capacity_bytes: u64,
    pub pool_data_end: u64,
    pub envelope_count: usize,
    pub identity_count: usize,
    pub active_sessions: usize,
    pub total_connects: u64,
    pub total_evictions: u64,
    pub udp_packets: u64,
    pub tcp_connections: u64,
    pub dropped_scanners: u64,
    pub room_aliases: usize,
    pub peer_aliases: usize,
    pub last_relay_timestamp: u64,
}

/// Run the live ratatui dashboard until the operator presses `q`.
pub fn run_dashboard(stats: Arc<RwLock<DashboardStats>>) -> io::Result<()> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let result = (|| -> io::Result<()> {
        loop {
            let snapshot = *stats
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            terminal.draw(|frame| draw_dashboard(frame, &snapshot))?;
            if event::poll(Duration::from_millis(250))?
                && let Event::Key(key) = event::read()?
                && matches!(key.code, KeyCode::Char('q') | KeyCode::Esc)
            {
                return Ok(());
            }
        }
    })();

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    result
}

fn draw_dashboard(frame: &mut ratatui::Frame, stats: &DashboardStats) {
    let area = frame.area();
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(0)])
        .split(area);

    let title = Paragraph::new(Line::from(vec![
        Span::styled(
            "toloo-server",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("  operator dashboard  "),
        Span::styled("press q to quit", Style::default().fg(Color::DarkGray)),
    ]))
    .block(Block::default().borders(Borders::ALL));
    frame.render_widget(title, chunks[0]);

    let body = Paragraph::new(vec![
        Line::from(format!(
            "Pool: {} / {} bytes  •  {} envelopes",
            stats.pool_data_end, stats.pool_capacity_bytes, stats.envelope_count
        )),
        Line::from(format!(
            "Identities: {}  •  Active sessions: {}  •  Connects: {}  •  Evictions: {}",
            stats.identity_count,
            stats.active_sessions,
            stats.total_connects,
            stats.total_evictions
        )),
        Line::from(format!(
            "UDP packets: {}  •  TCP connections: {}  •  Dropped scanners/probers: {}",
            stats.udp_packets, stats.tcp_connections, stats.dropped_scanners
        )),
        Line::from(format!(
            "Aliases: {} rooms / {} peers  •  Relay Unix time: {}",
            stats.room_aliases, stats.peer_aliases, stats.last_relay_timestamp
        )),
        Line::from(""),
        Line::from(Span::styled(
            "Headless mode is the default; --tui shows this live operator view.",
            Style::default().fg(Color::DarkGray),
        )),
    ])
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title("Runtime statistics"),
    );
    frame.render_widget(body, chunks[1]);
}
