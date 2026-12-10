//! `msks tui`: a terminal view over the daemon API.
//!
//! Tabs: workspaces, secrets, images, egress. One focus only (the table of the
//! current tab), so there are no focus traps: arrows move, Tab/Shift-Tab or
//! Left/Right change tab, `q` or Esc quits at any time.

use crate::client::Client;
use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use hyper::Method;
use ratatui::{
    Frame,
    layout::{Constraint, Layout},
    style::{Modifier, Style},
    widgets::{Block, Borders, Paragraph, Row, Table, TableState, Tabs},
};
use serde_json::Value;
use std::time::{Duration, Instant};

pub const TABS: [&str; 4] = ["Workspaces", "Secrets", "Images", "Egress"];

#[derive(Debug, PartialEq)]
pub enum Action {
    None,
    Quit,
    Refresh,
    Start(String),
    Stop(String),
}

#[derive(Default)]
pub struct App {
    pub tab: usize,
    pub rows: [Vec<Vec<String>>; 4],
    pub sel: [usize; 4],
    pub status: String,
}

fn s(v: &Value, k: &str) -> String {
    match v.get(k) {
        Some(Value::String(x)) => x.clone(),
        Some(Value::Null) | None => "-".into(),
        Some(o) => o.to_string(),
    }
}

/// Table rows for a tab from the API's JSON array.
pub fn rows_from_json(tab: usize, v: &Value) -> Vec<Vec<String>> {
    let items = v.as_array().cloned().unwrap_or_default();
    items
        .iter()
        .map(|w| match tab {
            0 => vec![s(w, "name"), s(w, "status"), s(w, "id")],
            1 => {
                let ws: Vec<&str> = w["workspaces"]
                    .as_array()
                    .map(|a| a.iter().filter_map(Value::as_str).collect())
                    .unwrap_or_default();
                let scope = if ws.is_empty() {
                    "*".into()
                } else {
                    ws.join(",")
                };
                vec![
                    format!("{scope}/{}", s(w, "name")),
                    // `GET /secrets` reports `locked`, not `unlocked`.
                    if w["locked"] == true {
                        "locked"
                    } else {
                        "open"
                    }
                    .into(),
                ]
            }
            // `GET /images` has no size or id: ref, default, hash prefix.
            2 => vec![
                s(w, "ref"),
                if w["default"] == true { "default" } else { "" }.into(),
                s(w, "hash").chars().take(12).collect(),
            ],
            _ => vec![s(w, "name")],
        })
        .collect()
}

impl App {
    fn len(&self) -> usize {
        self.rows[self.tab].len()
    }

    pub fn current(&self) -> Option<&Vec<String>> {
        self.rows[self.tab].get(self.sel[self.tab])
    }

    pub fn key(&mut self, k: KeyEvent) -> Action {
        if k.kind == KeyEventKind::Release {
            return Action::None;
        }
        let n = TABS.len();
        match k.code {
            KeyCode::Char('q') | KeyCode::Esc => Action::Quit,
            KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => Action::Quit,
            KeyCode::Tab | KeyCode::Right => {
                self.tab = (self.tab + 1) % n;
                Action::Refresh
            }
            KeyCode::BackTab | KeyCode::Left => {
                self.tab = (self.tab + n - 1) % n;
                Action::Refresh
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if self.len() > 0 {
                    let i = &mut self.sel[self.tab];
                    *i = (*i + 1).min(self.rows[self.tab].len() - 1);
                }
                Action::None
            }
            KeyCode::Up | KeyCode::Char('k') => {
                let i = &mut self.sel[self.tab];
                *i = i.saturating_sub(1);
                Action::None
            }
            KeyCode::Char('r') => Action::Refresh,
            KeyCode::Char('s') if self.tab == 0 => self
                .current()
                .map_or(Action::None, |r| Action::Start(r[2].clone())),
            KeyCode::Char('x') if self.tab == 0 => self
                .current()
                .map_or(Action::None, |r| Action::Stop(r[2].clone())),
            _ => Action::None,
        }
    }

    pub fn draw(&self, f: &mut Frame) {
        let [head, body, foot] = Layout::vertical([
            Constraint::Length(3),
            Constraint::Min(1),
            Constraint::Length(1),
        ])
        .areas(f.area());
        f.render_widget(
            Tabs::new(TABS.to_vec())
                .select(self.tab)
                .block(Block::default().borders(Borders::ALL).title("msks"))
                .highlight_style(Style::default().add_modifier(Modifier::REVERSED)),
            head,
        );
        let rows: Vec<Row> = self.rows[self.tab]
            .iter()
            .map(|r| Row::new(r.clone()))
            .collect();
        let width = self.rows[self.tab].first().map_or(1, Vec::len);
        let table = Table::new(rows, vec![Constraint::Fill(1); width])
            .block(Block::default().borders(Borders::ALL).title(TABS[self.tab]))
            .row_highlight_style(Style::default().add_modifier(Modifier::REVERSED));
        let mut st = TableState::default();
        if self.len() > 0 {
            st.select(Some(self.sel[self.tab].min(self.len() - 1)));
        }
        f.render_stateful_widget(table, body, &mut st);
        let help = "←/→ tab  ↑/↓ select  r refresh  s start  x stop  q quit";
        let line = if self.status.is_empty() {
            help.to_string()
        } else {
            format!("{}  |  {help}", self.status)
        };
        f.render_widget(Paragraph::new(line), foot);
    }
}

async fn get(c: &Client, path: &str) -> Result<Value> {
    let (status, v) = c.request(Method::GET, path, None).await?;
    if status >= 400 {
        anyhow::bail!("{status}: {}", s(&v, "detail"));
    }
    Ok(v)
}

async fn refresh(c: &Client, app: &mut App) {
    let path = match app.tab {
        0 => "/api/v1/workspaces".to_string(),
        1 => "/api/v1/secrets".to_string(),
        2 => "/api/v1/images".to_string(),
        _ => match app.rows[0].get(app.sel[0]) {
            Some(r) => format!("/api/v1/workspaces/{}/egress", r[2]),
            None => {
                app.rows[3].clear();
                return;
            }
        },
    };
    match get(c, &path).await {
        Ok(v) if app.tab == 3 => {
            app.rows[3] = serde_json::to_string_pretty(&v)
                .unwrap_or_default()
                .lines()
                .map(|l| vec![l.to_string()])
                .collect();
            app.status.clear();
        }
        Ok(v) => {
            app.rows[app.tab] = rows_from_json(app.tab, &v);
            app.status.clear();
        }
        Err(e) => app.status = e.to_string(),
    }
}

pub async fn run(c: &Client) -> Result<()> {
    let mut term = ratatui::init();
    let res = event_loop(c, &mut term).await;
    ratatui::restore();
    res
}

async fn event_loop(c: &Client, term: &mut ratatui::DefaultTerminal) -> Result<()> {
    let mut app = App::default();
    if app.rows[0].is_empty() {
        let mut first = App::default();
        for t in 0..2 {
            first.tab = t;
            refresh(c, &mut first).await;
        }
        app.rows = first.rows;
        app.status = first.status;
    }
    let mut last = Instant::now();
    loop {
        term.draw(|f| app.draw(f))?;
        if event::poll(Duration::from_millis(250))?
            && let Event::Key(k) = event::read()?
        {
            let act = app.key(k);
            let is_start = matches!(act, Action::Start(_));
            let post = match act {
                Action::Quit => return Ok(()),
                Action::None => false,
                Action::Refresh => true,
                Action::Start(id) | Action::Stop(id) => {
                    let verb = if is_start { "start" } else { "stop" };
                    let p = format!("/api/v1/workspaces/{id}/{verb}");
                    app.status = match c.request(Method::POST, &p, None).await {
                        Ok((st, _)) if st < 400 => format!("{verb} ok"),
                        Ok((st, v)) => format!("{verb}: {st} {}", s(&v, "detail")),
                        Err(e) => e.to_string(),
                    };
                    true
                }
            };
            if post {
                refresh(c, &mut app).await;
                last = Instant::now();
            }
        }
        if last.elapsed() > Duration::from_secs(3) {
            refresh(c, &mut app).await;
            last = Instant::now();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::{Terminal, backend::TestBackend};
    use serde_json::json;

    fn key(c: KeyCode) -> KeyEvent {
        KeyEvent::new(c, KeyModifiers::NONE)
    }

    fn app() -> App {
        let mut a = App::default();
        a.rows[0] = rows_from_json(
            0,
            &json!([{"name":"a","status":"running","id":"1"},{"name":"b","status":"stopped","id":"2"}]),
        );
        a
    }

    #[test]
    fn rows_per_tab() {
        let r = rows_from_json(
            1,
            &json!([{"name":"k","workspaces":["w1","w2"],"locked":true},{"name":"p","workspaces":[],"locked":false}]),
        );
        assert_eq!(
            r,
            vec![
                vec!["w1,w2/k".to_string(), "locked".into()],
                vec!["*/p".to_string(), "open".into()]
            ]
        );
        assert_eq!(rows_from_json(0, &json!({})), Vec::<Vec<String>>::new());
    }

    #[test]
    fn image_rows_read_what_the_api_sends() {
        let r = rows_from_json(
            2,
            &json!([{"ref":"deb:12","hash":"0123456789abcdef","default":true},{"ref":"alp:3","hash":"ff"}]),
        );
        assert_eq!(r[0], ["deb:12", "default", "0123456789ab"]);
        assert_eq!(r[1], ["alp:3", "", "ff"]);
    }

    #[test]
    fn navigation_never_traps() {
        let mut a = app();
        assert_eq!(a.key(key(KeyCode::Down)), Action::None);
        assert_eq!(a.key(key(KeyCode::Down)), Action::None);
        assert_eq!(a.sel[0], 1);
        assert_eq!(a.key(key(KeyCode::Char('x'))), Action::Stop("2".into()));
        assert_eq!(a.key(key(KeyCode::Up)), Action::None);
        assert_eq!(a.key(key(KeyCode::Char('s'))), Action::Start("1".into()));
        // Tab cycles through every tab and back; empty tabs accept keys.
        for _ in 0..4 {
            a.key(key(KeyCode::Tab));
            a.key(key(KeyCode::Down));
            if a.tab != 0 {
                assert_eq!(a.key(key(KeyCode::Char('s'))), Action::None);
            }
        }
        assert_eq!(a.tab, 0);
        a.key(key(KeyCode::BackTab));
        assert_eq!(a.tab, 3);
        assert_eq!(a.key(key(KeyCode::Esc)), Action::Quit);
    }

    #[test]
    fn renders_rows_and_tabs() {
        let mut t = Terminal::new(TestBackend::new(60, 10)).unwrap();
        t.draw(|f| app().draw(f)).unwrap();
        let text: String = t
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|c| c.symbol())
            .collect();
        for want in ["Workspaces", "Egress", "running", "stopped", "quit"] {
            assert!(text.contains(want), "missing {want}");
        }
    }
}
