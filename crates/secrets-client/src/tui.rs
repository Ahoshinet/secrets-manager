//! Interactive terminal UI for managing projects and secrets.

use std::io;
use std::time::Duration;

use anyhow::{Context, Result};
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap};
use ratatui::Frame;
use ratatui::{symbols, Terminal};
use secrecy::{ExposeSecret, SecretString};
use zeroize::{Zeroize, Zeroizing};

use crate::api::{Api, ProjectInfo, SecretMap};

pub fn run(api: &Api) -> Result<i32> {
    let mut terminal = TerminalGuard::enter()?;
    let mut app = App::new(api);
    app.refresh_projects();

    while !app.should_quit {
        terminal.draw(|frame| draw(frame, &app))?;
        if event::poll(Duration::from_millis(200))? {
            if let Event::Key(key) = event::read()? {
                if key.kind == KeyEventKind::Press {
                    app.handle_key(key);
                }
            }
        }
    }

    Ok(0)
}

struct TerminalGuard {
    terminal: Terminal<CrosstermBackend<io::Stdout>>,
}

impl TerminalGuard {
    fn enter() -> Result<Self> {
        enable_raw_mode().context("failed to enable raw mode")?;
        let mut stdout = io::stdout();
        execute!(stdout, EnterAlternateScreen).context("failed to enter alternate screen")?;
        let backend = CrosstermBackend::new(stdout);
        let mut terminal = Terminal::new(backend)?;
        terminal.clear()?;
        Ok(Self { terminal })
    }
}

impl std::ops::Deref for TerminalGuard {
    type Target = Terminal<CrosstermBackend<io::Stdout>>;

    fn deref(&self) -> &Self::Target {
        &self.terminal
    }
}

impl std::ops::DerefMut for TerminalGuard {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.terminal
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(self.terminal.backend_mut(), LeaveAlternateScreen);
        let _ = self.terminal.show_cursor();
    }
}

struct App<'a> {
    api: &'a Api,
    projects: Vec<ProjectInfo>,
    secrets: SecretMap,
    selected_project: usize,
    selected_secret: usize,
    focus: Focus,
    mode: Mode,
    reveal_selected: bool,
    status: String,
    should_quit: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Focus {
    Projects,
    Secrets,
}

enum Mode {
    Normal,
    Help,
    Input(InputMode),
    ConfirmDeleteSecret { project: String, key: String },
    ConfirmDeleteProject { project: String },
}

struct InputMode {
    title: &'static str,
    value: Zeroizing<String>,
    secret: bool,
    action: InputAction,
}

enum InputAction {
    CreateProject,
    CreateSecretKey,
    SetSecretValue { project: String, key: String },
}

impl<'a> App<'a> {
    fn new(api: &'a Api) -> Self {
        Self {
            api,
            projects: Vec::new(),
            secrets: SecretMap::new(),
            selected_project: 0,
            selected_secret: 0,
            focus: Focus::Projects,
            mode: Mode::Normal,
            reveal_selected: false,
            status: "Loading projects...".to_string(),
            should_quit: false,
        }
    }

    fn handle_key(&mut self, key: KeyEvent) {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.cancel_input();
            self.should_quit = true;
            return;
        }

        match self.mode {
            Mode::Normal => self.handle_normal_key(key),
            Mode::Help => self.handle_help_key(key),
            Mode::Input(_) => self.handle_input_key(key),
            Mode::ConfirmDeleteSecret { .. } | Mode::ConfirmDeleteProject { .. } => {
                self.handle_confirm_key(key)
            }
        }
    }

    fn handle_input_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc => self.cancel_input(),
            KeyCode::Enter => self.submit_input(),
            KeyCode::Backspace => {
                if let Mode::Input(input) = &mut self.mode {
                    input.value.pop();
                }
            }
            KeyCode::Char(c) => {
                if !key.modifiers.contains(KeyModifiers::CONTROL) {
                    if let Mode::Input(input) = &mut self.mode {
                        input.value.push(c);
                    }
                }
            }
            _ => {}
        }
    }

    fn handle_confirm_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char('y') | KeyCode::Char('Y') => match self.mode {
                Mode::ConfirmDeleteSecret { .. } => self.delete_selected_secret(),
                Mode::ConfirmDeleteProject { .. } => self.delete_selected_project(),
                _ => {}
            },
            KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                self.mode = Mode::Normal;
                self.status = "Delete cancelled".to_string();
            }
            _ => {}
        }
    }

    fn handle_normal_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => self.should_quit = true,
            KeyCode::Char('?') | KeyCode::Char('h') => self.mode = Mode::Help,
            KeyCode::Tab => self.focus = self.focus.next(),
            KeyCode::BackTab => self.focus = self.focus.previous(),
            KeyCode::Up | KeyCode::Char('k') => self.move_selection(-1),
            KeyCode::Down | KeyCode::Char('j') => self.move_selection(1),
            KeyCode::Char('r') => self.refresh_projects(),
            KeyCode::Char('p') => self.start_create_project(),
            KeyCode::Char('a') => self.start_create_secret(),
            KeyCode::Char('e') => self.start_edit_secret(),
            KeyCode::Char('d') => self.start_delete(),
            KeyCode::Char('v') => self.toggle_reveal(),
            _ => {}
        }
    }

    fn handle_help_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc
            | KeyCode::Enter
            | KeyCode::Char('q')
            | KeyCode::Char('?')
            | KeyCode::Char('h') => {
                self.mode = Mode::Normal;
            }
            _ => {}
        }
    }

    fn move_selection(&mut self, delta: isize) {
        match self.focus {
            Focus::Projects => {
                if self.projects.is_empty() {
                    return;
                }
                self.selected_project =
                    move_index(self.selected_project, self.projects.len(), delta);
                self.load_selected_project();
            }
            Focus::Secrets => {
                if self.secrets.is_empty() {
                    return;
                }
                self.selected_secret = move_index(self.selected_secret, self.secrets.len(), delta);
                self.reveal_selected = false;
            }
        }
    }

    fn refresh_projects(&mut self) {
        match self.api.list_projects() {
            Ok(projects) => {
                let previous = self.active_project_name().map(str::to_string);
                self.projects = projects;
                if let Some(previous) = previous {
                    if let Some(index) = self.projects.iter().position(|p| p.name == previous) {
                        self.selected_project = index;
                    }
                }
                self.clamp_project_selection();
                self.load_selected_project();
                if self.projects.is_empty() {
                    self.status = "No projects yet. Press p to create one.".to_string();
                }
            }
            Err(e) => {
                self.projects.clear();
                self.secrets.clear();
                self.selected_project = 0;
                self.selected_secret = 0;
                self.status = format!("Failed to load projects: {e}");
            }
        }
    }

    fn load_selected_project(&mut self) {
        let Some(project) = self.active_project_name().map(str::to_string) else {
            self.secrets.clear();
            self.selected_secret = 0;
            return;
        };

        match self.api.get_secrets(&project) {
            Ok(secrets) => {
                let previous = self.selected_key().map(str::to_string);
                self.secrets = secrets;
                if let Some(previous) = previous {
                    if let Some(index) = self.secrets.keys().position(|key| key == &previous) {
                        self.selected_secret = index;
                    }
                }
                self.clamp_secret_selection();
                self.reveal_selected = false;
                self.status = format!("Loaded project `{project}`");
            }
            Err(e) => {
                self.secrets.clear();
                self.selected_secret = 0;
                self.reveal_selected = false;
                self.status = format!("Failed to load `{project}`: {e}");
            }
        }
    }

    fn start_create_project(&mut self) {
        self.mode = Mode::Input(InputMode {
            title: "New project name",
            value: Zeroizing::new(String::new()),
            secret: false,
            action: InputAction::CreateProject,
        });
    }

    fn start_create_secret(&mut self) {
        if self.active_project_name().is_none() {
            self.status = "Create a project before adding secrets".to_string();
            return;
        }
        self.mode = Mode::Input(InputMode {
            title: "New secret name",
            value: Zeroizing::new(String::new()),
            secret: false,
            action: InputAction::CreateSecretKey,
        });
    }

    fn start_edit_secret(&mut self) {
        let Some(project) = self.active_project_name().map(str::to_string) else {
            self.status = "No project selected".to_string();
            return;
        };
        let Some(key) = self.selected_key().map(str::to_string) else {
            self.status = "No secret selected".to_string();
            return;
        };
        self.mode = Mode::Input(InputMode {
            title: "Secret value",
            value: Zeroizing::new(String::new()),
            secret: true,
            action: InputAction::SetSecretValue { project, key },
        });
    }

    fn start_delete(&mut self) {
        match self.focus {
            Focus::Projects => self.start_delete_project(),
            Focus::Secrets => self.start_delete_secret(),
        }
    }

    fn start_delete_project(&mut self) {
        let Some(project) = self.active_project_name().map(str::to_string) else {
            self.status = "No project selected".to_string();
            return;
        };
        self.mode = Mode::ConfirmDeleteProject { project };
    }

    fn start_delete_secret(&mut self) {
        let Some(project) = self.active_project_name().map(str::to_string) else {
            self.status = "No project selected".to_string();
            return;
        };
        let Some(key) = self.selected_key().map(str::to_string) else {
            self.status = "No secret selected".to_string();
            return;
        };
        self.mode = Mode::ConfirmDeleteSecret { project, key };
    }

    fn toggle_reveal(&mut self) {
        if self.selected_key().is_some() {
            self.reveal_selected = !self.reveal_selected;
        }
    }

    fn submit_input(&mut self) {
        let mode = std::mem::replace(&mut self.mode, Mode::Normal);
        let Mode::Input(mut input) = mode else {
            return;
        };

        match input.action {
            InputAction::CreateProject => {
                let name = input.value.trim().to_string();
                input.value.zeroize();
                if !valid_project_name(&name) {
                    self.status =
                        "Invalid project name. Use 1-64 chars: A-Z a-z 0-9 _ -".to_string();
                    return;
                }
                match self.api.create_project(&name) {
                    Ok(_) => {
                        self.status = format!("Created project `{name}`");
                        self.refresh_projects();
                        if let Some(index) = self.projects.iter().position(|p| p.name == name) {
                            self.selected_project = index;
                            self.load_selected_project();
                        }
                    }
                    Err(e) => self.status = format!("Failed to create project: {e}"),
                }
            }
            InputAction::CreateSecretKey => {
                let key = input.value.trim().to_string();
                input.value.zeroize();
                if !valid_secret_key(&key) {
                    self.status =
                        "Invalid secret name. Use 1-128 chars: A-Z a-z 0-9 _ . -".to_string();
                    return;
                }
                let Some(project) = self.active_project_name().map(str::to_string) else {
                    self.status = "No project selected".to_string();
                    return;
                };
                self.mode = Mode::Input(InputMode {
                    title: "Secret value",
                    value: Zeroizing::new(String::new()),
                    secret: true,
                    action: InputAction::SetSecretValue { project, key },
                });
            }
            InputAction::SetSecretValue { project, key } => {
                let mut value = input.value.to_string();
                input.value.zeroize();
                let secret = SecretString::from(value.clone());
                value.zeroize();
                match self.api.set_secret(&project, &key, &secret) {
                    Ok(()) => {
                        self.status = format!("Saved `{key}` in `{project}`");
                        self.load_selected_project();
                        if let Some(index) = self.secrets.keys().position(|name| name == &key) {
                            self.selected_secret = index;
                        }
                    }
                    Err(e) => self.status = format!("Failed to save secret: {e}"),
                }
            }
        }
    }

    fn cancel_input(&mut self) {
        let mode = std::mem::replace(&mut self.mode, Mode::Normal);
        if let Mode::Input(mut input) = mode {
            input.value.zeroize();
        }
        self.status = "Cancelled".to_string();
    }

    fn delete_selected_secret(&mut self) {
        let mode = std::mem::replace(&mut self.mode, Mode::Normal);
        let Mode::ConfirmDeleteSecret { project, key } = mode else {
            return;
        };
        match self.api.delete_secret(&project, &key) {
            Ok(()) => {
                self.status = format!("Deleted `{key}` from `{project}`");
                self.load_selected_project();
            }
            Err(e) => self.status = format!("Failed to delete secret: {e}"),
        }
    }

    fn delete_selected_project(&mut self) {
        let mode = std::mem::replace(&mut self.mode, Mode::Normal);
        let Mode::ConfirmDeleteProject { project } = mode else {
            return;
        };
        match self.api.delete_project(&project) {
            Ok(()) => {
                self.refresh_projects();
                self.status = format!("Deleted project `{project}`");
            }
            Err(e) => self.status = format!("Failed to delete project: {e}"),
        }
    }

    fn active_project_name(&self) -> Option<&str> {
        self.projects
            .get(self.selected_project)
            .map(|project| project.name.as_str())
    }

    fn selected_key(&self) -> Option<&str> {
        self.secrets
            .keys()
            .nth(self.selected_secret)
            .map(|key| key.as_str())
    }

    fn selected_value(&self) -> Option<&str> {
        self.selected_key()
            .and_then(|key| self.secrets.get(key))
            .map(|value| value.expose_secret())
    }

    fn clamp_project_selection(&mut self) {
        if self.projects.is_empty() {
            self.selected_project = 0;
        } else if self.selected_project >= self.projects.len() {
            self.selected_project = self.projects.len() - 1;
        }
    }

    fn clamp_secret_selection(&mut self) {
        if self.secrets.is_empty() {
            self.selected_secret = 0;
        } else if self.selected_secret >= self.secrets.len() {
            self.selected_secret = self.secrets.len() - 1;
        }
    }
}

impl Focus {
    fn next(self) -> Self {
        match self {
            Focus::Projects => Focus::Secrets,
            Focus::Secrets => Focus::Projects,
        }
    }

    fn previous(self) -> Self {
        self.next()
    }
}

fn move_index(current: usize, len: usize, delta: isize) -> usize {
    let max = len.saturating_sub(1) as isize;
    (current as isize + delta).clamp(0, max) as usize
}

fn valid_project_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn valid_secret_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 128
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn draw(frame: &mut Frame<'_>, app: &App<'_>) {
    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Min(8),
            Constraint::Length(3),
            Constraint::Length(1),
        ])
        .split(frame.area());

    let body = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(34), Constraint::Percentage(66)])
        .split(root[0]);

    draw_projects(frame, app, body[0]);
    draw_secrets(frame, app, body[1]);
    draw_status(frame, app, root[1]);
    draw_keys(frame, root[2]);

    match &app.mode {
        Mode::Normal => {}
        Mode::Help => draw_help(frame),
        Mode::Input(input) => draw_input(frame, input),
        Mode::ConfirmDeleteSecret { project, key } => draw_confirm_secret(frame, project, key),
        Mode::ConfirmDeleteProject { project } => draw_confirm_project(frame, project),
    }
}

fn draw_projects(frame: &mut Frame<'_>, app: &App<'_>, area: Rect) {
    let items: Vec<ListItem> = app
        .projects
        .iter()
        .map(|project| {
            let created = if project.created_at.is_empty() {
                String::new()
            } else {
                format!("  {}", project.created_at)
            };
            ListItem::new(Line::from(vec![
                Span::styled(project.name.clone(), Style::default().fg(Color::White)),
                Span::styled(created, Style::default().fg(Color::DarkGray)),
            ]))
        })
        .collect();

    let title = if app.focus == Focus::Projects {
        " Projects * "
    } else {
        " Projects "
    };
    let list = List::new(items)
        .block(panel(title, app.focus == Focus::Projects))
        .highlight_symbol(symbols::line::VERTICAL)
        .highlight_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        );

    let mut state = ListState::default();
    if !app.projects.is_empty() {
        state.select(Some(app.selected_project));
    }
    frame.render_stateful_widget(list, area, &mut state);
}

fn draw_secrets(frame: &mut Frame<'_>, app: &App<'_>, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(5), Constraint::Length(5)])
        .split(area);

    let items: Vec<ListItem> = app
        .secrets
        .keys()
        .map(|key| ListItem::new(key.as_str()))
        .collect();

    let title = match app.active_project_name() {
        Some(project) if app.focus == Focus::Secrets => format!(" Secrets: {project} * "),
        Some(project) => format!(" Secrets: {project} "),
        None => " Secrets ".to_string(),
    };
    let list = List::new(items)
        .block(panel(title, app.focus == Focus::Secrets))
        .highlight_symbol(symbols::line::VERTICAL)
        .highlight_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        );

    let mut state = ListState::default();
    if !app.secrets.is_empty() {
        state.select(Some(app.selected_secret));
    }
    frame.render_stateful_widget(list, chunks[0], &mut state);

    let detail = match app.selected_key() {
        Some(key) => {
            let value = if app.reveal_selected {
                app.selected_value().unwrap_or("")
            } else {
                "********"
            };
            vec![
                Line::from(vec![
                    Span::styled("key   ", Style::default().fg(Color::DarkGray)),
                    Span::raw(key.to_string()),
                ]),
                Line::from(vec![
                    Span::styled("value ", Style::default().fg(Color::DarkGray)),
                    Span::raw(value.to_string()),
                ]),
            ]
        }
        None => vec![Line::from("No secret selected")],
    };

    let detail = Paragraph::new(detail)
        .block(Block::default().borders(Borders::ALL).title(" Selected "))
        .wrap(Wrap { trim: false });
    frame.render_widget(detail, chunks[1]);
}

fn draw_status(frame: &mut Frame<'_>, app: &App<'_>, area: Rect) {
    let status = Paragraph::new(app.status.as_str())
        .block(Block::default().borders(Borders::ALL).title(" Status "))
        .wrap(Wrap { trim: true });
    frame.render_widget(status, area);
}

fn draw_keys(frame: &mut Frame<'_>, area: Rect) {
    let keys =
        "? help  Tab focus  j/k move  p project  a add  e edit  d delete  v reveal  r refresh  q quit";
    let help = Paragraph::new(keys)
        .alignment(Alignment::Center)
        .style(Style::default().fg(Color::DarkGray));
    frame.render_widget(help, area);
}

fn draw_help(frame: &mut Frame<'_>) {
    let area = centered_rect(74, 22, frame.area());
    frame.render_widget(Clear, area);

    let body = vec![
        Line::from(Span::styled(
            "Navigation",
            Style::default().add_modifier(Modifier::BOLD),
        )),
        Line::from("  Tab          switch between Projects and Secrets"),
        Line::from("  j/k or arrows move selection"),
        Line::from("  r            refresh from server"),
        Line::from(""),
        Line::from(Span::styled(
            "Projects",
            Style::default().add_modifier(Modifier::BOLD),
        )),
        Line::from("  p            create project"),
        Line::from("  d            delete selected project when Projects is focused"),
        Line::from("  names        1-64 chars: A-Z a-z 0-9 _ -"),
        Line::from(""),
        Line::from(Span::styled(
            "Secrets",
            Style::default().add_modifier(Modifier::BOLD),
        )),
        Line::from("  a            add secret to selected project"),
        Line::from("  e            replace selected secret value"),
        Line::from("  d            delete selected secret when Secrets is focused"),
        Line::from("  v            reveal/hide selected value"),
        Line::from("  names        1-128 chars: A-Z a-z 0-9 _ . -"),
        Line::from(""),
        Line::from("Values are masked by default and only shown for the selected secret."),
        Line::from("Press Esc, Enter, h, ?, or q to close this help."),
    ];

    let popup = Paragraph::new(body)
        .block(Block::default().borders(Borders::ALL).title(" Help "))
        .wrap(Wrap { trim: false });
    frame.render_widget(popup, area);
}

fn draw_input(frame: &mut Frame<'_>, input: &InputMode) {
    let area = centered_rect(62, 7, frame.area());
    frame.render_widget(Clear, area);

    let value = if input.secret {
        "*".repeat(input.value.chars().count())
    } else {
        input.value.to_string()
    };
    let body = vec![
        Line::from(input.title),
        Line::from(""),
        Line::from(value),
        Line::from(""),
        Line::from(Span::styled(
            "Enter submit  Esc cancel",
            Style::default().fg(Color::DarkGray),
        )),
    ];
    let popup = Paragraph::new(body)
        .block(Block::default().borders(Borders::ALL).title(" Input "))
        .wrap(Wrap { trim: false });
    frame.render_widget(popup, area);
}

fn draw_confirm_secret(frame: &mut Frame<'_>, project: &str, key: &str) {
    let area = centered_rect(62, 7, frame.area());
    frame.render_widget(Clear, area);
    let body = vec![
        Line::from("Delete this secret?"),
        Line::from(""),
        Line::from(format!("{project} / {key}")),
        Line::from(""),
        Line::from(Span::styled(
            "y delete  n/Esc cancel",
            Style::default().fg(Color::DarkGray),
        )),
    ];
    let popup = Paragraph::new(body)
        .block(Block::default().borders(Borders::ALL).title(" Confirm "))
        .wrap(Wrap { trim: false });
    frame.render_widget(popup, area);
}

fn draw_confirm_project(frame: &mut Frame<'_>, project: &str) {
    let area = centered_rect(62, 8, frame.area());
    frame.render_widget(Clear, area);
    let body = vec![
        Line::from("Delete this project and all of its secrets?"),
        Line::from(""),
        Line::from(project.to_string()),
        Line::from(""),
        Line::from(Span::styled(
            "y delete  n/Esc cancel",
            Style::default().fg(Color::DarkGray),
        )),
    ];
    let popup = Paragraph::new(body)
        .block(Block::default().borders(Borders::ALL).title(" Confirm "))
        .wrap(Wrap { trim: false });
    frame.render_widget(popup, area);
}

fn panel<T: Into<Line<'static>>>(title: T, focused: bool) -> Block<'static> {
    let border_style = if focused {
        Style::default().fg(Color::Cyan)
    } else {
        Style::default().fg(Color::DarkGray)
    };
    Block::default()
        .borders(Borders::ALL)
        .border_style(border_style)
        .title(title)
}

fn centered_rect(width: u16, height: u16, area: Rect) -> Rect {
    let popup_width = width.min(area.width.saturating_sub(2)).max(20);
    let popup_height = height.min(area.height.saturating_sub(2)).max(5);
    Rect {
        x: area.x + area.width.saturating_sub(popup_width) / 2,
        y: area.y + area.height.saturating_sub(popup_height) / 2,
        width: popup_width,
        height: popup_height,
    }
}
