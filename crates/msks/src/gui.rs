//! `msks gui` (feature `gui`): a desktop window over the daemon API, built
//! with iced. Same tabs and rows as the TUI (`crate::tui`), plus the egress
//! decider: while a workspace is selected the window registers as its
//! decider and shows held requests above the tabs.

use crate::client::Client;
use crate::tui::{TABS, rows_from_json};
use futures_util::StreamExt;
use hyper::Method;
use iced::futures::SinkExt;
use iced::widget::{Column, button, row, scrollable, text};
use iced::{Element, Subscription, Task};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;
use tokio_tungstenite::tungstenite::Message;

/// A held egress request waiting for this window's verdict.
#[derive(Debug, Clone, PartialEq)]
pub struct Held {
    id: String,
    host: String,
    port: u64,
}

/// The verdict buttons: label, decision, duration.
const VERDICTS: [(&str, &str, &str); 4] = [
    ("Allow once", "allow", "once"),
    ("Allow 15m", "allow", "15m"),
    ("Allow forever", "allow", "forever"),
    ("Deny", "deny", "once"),
];

#[derive(Debug, Clone)]
pub enum Msg {
    Tab(usize),
    Tick,
    Loaded(usize, Result<Vec<Vec<String>>, String>),
    Select(usize),
    Act(&'static str),
    Done(Result<String, String>),
    Held(Held),
    Resolved(String),
    Decide(String, &'static str, &'static str),
    DeciderErr(String),
}

pub struct Gui {
    c: Arc<Client>,
    tab: usize,
    rows: Vec<Vec<String>>,
    sel: Option<usize>,
    /// The workspace picked on the first tab, by id: Start/Stop act on it
    /// and the egress tab shows its rules.
    ws: Option<String>,
    held: Vec<Held>,
    status: String,
    /// `status` holds a load error, which the next good load clears. An
    /// action's result (ok or error) stays until the next action.
    status_err: bool,
}

/// An `/events` frame as a decider message, if it is one.
fn decider_msg(frame: &Value) -> Option<Msg> {
    let d = &frame["data"];
    match frame["event"].as_str()? {
        "egress.request" => {
            let r = &d["request"];
            Some(Msg::Held(Held {
                id: r["id"].as_str()?.to_string(),
                host: r["dest_host"].as_str().unwrap_or("?").to_string(),
                port: r["dest_port"].as_u64().unwrap_or(0),
            }))
        }
        "egress.resolved" => Some(Msg::Resolved(d["request_id"].as_str()?.to_string())),
        "egress.decider_rejected" => Some(Msg::DeciderErr(format!(
            "not accepted as decider: {}",
            d["reason"].as_str().unwrap_or("?")
        ))),
        _ => None,
    }
}

/// Be `ws`'s decider for as long as the subscription lives; reconnect on
/// loss (the daemon replays live holds on registration).
fn decider(c: Arc<Client>, ws: String) -> impl iced::futures::Stream<Item = Msg> {
    iced::stream::channel(32, move |mut out| async move {
        loop {
            match c.websocket("/api/v1/events").await {
                Ok(mut sock) => {
                    let hello = json!({"type": "egress.decider", "workspace": ws});
                    let _ = futures_util::SinkExt::send(
                        &mut sock,
                        Message::Text(hello.to_string().into()),
                    )
                    .await;
                    while let Some(Ok(m)) = sock.next().await {
                        let Message::Text(t) = m else { continue };
                        let Some(msg) =
                            serde_json::from_str(&t).ok().as_ref().and_then(decider_msg)
                        else {
                            continue;
                        };
                        if out.send(msg).await.is_err() {
                            return;
                        }
                    }
                    let _ = out
                        .send(Msg::DeciderErr("decider connection lost".into()))
                        .await;
                }
                Err(e) => {
                    let _ = out.send(Msg::DeciderErr(format!("decider: {e}"))).await;
                }
            }
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
    })
}

fn path_for(tab: usize, ws_id: Option<&str>) -> Option<String> {
    Some(match tab {
        0 => "/api/v1/workspaces".into(),
        1 => "/api/v1/secrets".into(),
        2 => "/api/v1/images".into(),
        _ => format!("/api/v1/workspaces/{}/egress", ws_id?),
    })
}

async fn load(c: Arc<Client>, tab: usize, path: String) -> Msg {
    let r = match c.request(Method::GET, &path, None).await {
        Ok((st, v)) if st < 400 => Ok(if tab == 3 {
            serde_json::to_string_pretty(&v)
                .unwrap_or_default()
                .lines()
                .map(|l| vec![l.to_string()])
                .collect()
        } else {
            rows_from_json(tab, &v)
        }),
        Ok((st, v)) => Err(format!("{st}: {}", v["detail"])),
        Err(e) => Err(e.to_string()),
    };
    Msg::Loaded(tab, r)
}

impl Gui {
    fn boot(c: Client) -> (Self, Task<Msg>) {
        let g = Gui {
            c: Arc::new(c),
            tab: 0,
            rows: vec![],
            sel: None,
            ws: None,
            held: vec![],
            status: String::new(),
            status_err: false,
        };
        let t = g.refresh();
        (g, t)
    }

    fn refresh(&self) -> Task<Msg> {
        let Some(p) = path_for(self.tab, self.ws.as_deref()) else {
            return Task::none();
        };
        Task::perform(load(self.c.clone(), self.tab, p), |m| m)
    }

    pub fn update(&mut self, m: Msg) -> Task<Msg> {
        match m {
            Msg::Tab(t) => {
                self.tab = t;
                self.rows.clear();
                self.sel = None;
                self.status = if t == 3 && self.ws.is_none() {
                    "select a workspace first".into()
                } else {
                    String::new()
                };
                self.status_err = false;
                self.refresh()
            }
            Msg::Tick => self.refresh(),
            Msg::Loaded(t, r) if t == self.tab => {
                match r {
                    Ok(rows) => {
                        self.rows = rows;
                        if self.status_err {
                            self.status.clear();
                            self.status_err = false;
                        }
                    }
                    Err(e) => {
                        self.status = e;
                        self.status_err = true;
                    }
                }
                Task::none()
            }
            Msg::Loaded(..) => Task::none(),
            Msg::Select(i) => {
                self.sel = Some(i);
                if self.tab == 0 {
                    let ws = self.rows.get(i).map(|r| r[2].clone());
                    if ws != self.ws {
                        // The decider subscription follows the selection.
                        self.held.clear();
                    }
                    self.ws = ws;
                }
                Task::none()
            }
            Msg::Act(verb) => {
                let Some(id) = self.ws.clone() else {
                    return Task::none();
                };
                let c = self.c.clone();
                Task::perform(
                    async move {
                        let p = format!("/api/v1/workspaces/{id}/{verb}");
                        match c.request(Method::POST, &p, None).await {
                            Ok((st, _)) if st < 400 => Ok(format!("{verb} ok")),
                            Ok((st, v)) => Err(format!("{verb}: {st} {}", v["detail"])),
                            Err(e) => Err(e.to_string()),
                        }
                    },
                    Msg::Done,
                )
            }
            Msg::Done(r) => {
                self.status_err = false;
                self.status = r.unwrap_or_else(|e| e);
                self.refresh()
            }
            Msg::Held(h) => {
                if !self.held.iter().any(|x| x.id == h.id) {
                    self.held.push(h);
                }
                Task::none()
            }
            Msg::Resolved(id) => {
                self.held.retain(|h| h.id != id);
                Task::none()
            }
            Msg::DeciderErr(e) => {
                self.status = e;
                self.status_err = true;
                Task::none()
            }
            Msg::Decide(rid, decision, duration) => {
                let Some(ws) = self.ws.clone() else {
                    return Task::none();
                };
                self.held.retain(|h| h.id != rid);
                let c = self.c.clone();
                Task::perform(
                    async move {
                        let p = format!("/api/v1/workspaces/{ws}/egress/requests/{rid}");
                        let body = json!({"decision": decision, "duration": duration});
                        match c.request(Method::POST, &p, Some(body)).await {
                            Ok((st, _)) if st < 400 => Ok(format!("{decision} {duration}")),
                            Ok((st, v)) => Err(format!("{decision}: {st} {}", v["detail"])),
                            Err(e) => Err(e.to_string()),
                        }
                    },
                    Msg::Done,
                )
            }
        }
    }

    pub fn view(&self) -> Element<'_, Msg> {
        let tabs = TABS
            .iter()
            .enumerate()
            .fold(row![].spacing(6), |r, (i, n)| {
                let label = if i == self.tab {
                    format!("[{n}]")
                } else {
                    n.to_string()
                };
                r.push(button(text(label)).on_press(Msg::Tab(i)))
            });
        let mut held = Column::new().spacing(4);
        for h in &self.held {
            let r = VERDICTS.iter().fold(
                row![text(format!("{}:{} wants out", h.host, h.port))].spacing(6),
                |r, (label, d, u)| r.push(button(*label).on_press(Msg::Decide(h.id.clone(), d, u))),
            );
            held = held.push(r);
        }
        let mut list = Column::new().spacing(2);
        if self.tab == 3 {
            // Rules as read-only JSON lines.
            for r in &self.rows {
                list = list.push(text(r.join("")).font(iced::Font::MONOSPACE));
            }
        }
        for (i, r) in self.rows.iter().enumerate().filter(|_| self.tab != 3) {
            let line = r.join("   ");
            let line = if self.sel == Some(i) {
                format!("> {line}")
            } else {
                format!("  {line}")
            };
            list = list.push(button(text(line)).on_press(Msg::Select(i)));
        }
        let mut actions = row![].spacing(6);
        if self.tab == 0 {
            actions = actions
                .push(button("Start").on_press(Msg::Act("start")))
                .push(button("Stop").on_press(Msg::Act("stop")));
        }
        Column::new()
            .push_maybe((!self.held.is_empty()).then_some(held))
            .push(tabs)
            .push(scrollable(list).height(iced::Length::Fill))
            .push(actions)
            .push(text(&self.status))
            .spacing(8)
            .padding(10)
            .into()
    }

    fn subscription(&self) -> Subscription<Msg> {
        let tick = iced::time::every(Duration::from_secs(3)).map(|_| Msg::Tick);
        match &self.ws {
            Some(ws) => Subscription::batch([
                tick,
                Subscription::run_with_id(ws.clone(), decider(self.c.clone(), ws.clone())),
            ]),
            None => tick,
        }
    }
}

pub fn run(c: Client) -> anyhow::Result<()> {
    let cell = std::cell::RefCell::new(Some(c));
    iced::application("msks", Gui::update, Gui::view)
        .subscription(Gui::subscription)
        .run_with(move || Gui::boot(cell.borrow_mut().take().expect("boot once")))
        .map_err(|e| anyhow::anyhow!("{e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn egress_needs_a_selected_workspace() {
        assert_eq!(path_for(3, None), None);
        assert_eq!(
            path_for(3, Some("ab")).as_deref(),
            Some("/api/v1/workspaces/ab/egress")
        );
        assert_eq!(path_for(1, None).as_deref(), Some("/api/v1/secrets"));
    }

    #[test]
    fn stale_loads_are_ignored() {
        let c = Client::from_env().unwrap_or_else(|_| panic!("env"));
        let (mut g, _) = Gui::boot(c);
        let _ = g.update(Msg::Loaded(2, Ok(vec![vec!["x".into()]])));
        assert!(g.rows.is_empty());
        let _ = g.update(Msg::Loaded(
            0,
            Ok(vec![vec!["a".into(), "b".into(), "1".into()]]),
        ));
        assert_eq!(g.rows.len(), 1);
        let _ = g.update(Msg::Select(0));
        assert_eq!(g.ws.as_deref(), Some("1"));
    }

    #[test]
    fn selected_workspace_survives_a_tab_switch() {
        let (mut g, _) = Gui::boot(Client::from_env().unwrap());
        let ws_row = vec!["a".into(), "running".into(), "w1".into()];
        let _ = g.update(Msg::Loaded(0, Ok(vec![ws_row])));
        let _ = g.update(Msg::Select(0));
        let _ = g.update(Msg::Tab(3));
        assert_eq!(
            path_for(g.tab, g.ws.as_deref()).as_deref(),
            Some("/api/v1/workspaces/w1/egress")
        );
        // Picking a row on another tab leaves the workspace alone.
        let _ = g.update(Msg::Tab(1));
        let _ = g.update(Msg::Loaded(1, Ok(vec![vec!["*/k".into(), "no".into()]])));
        let _ = g.update(Msg::Select(0));
        assert_eq!(g.ws.as_deref(), Some("w1"));
    }

    #[test]
    fn event_frames_become_decider_messages() {
        let req = json!({"event": "egress.request", "data": {"workspace_id": "w",
            "request": {"id": "r1", "dest_host": "api.github.com", "dest_port": 443}}});
        let Some(Msg::Held(h)) = decider_msg(&req) else {
            panic!("held")
        };
        assert_eq!(
            (h.id.as_str(), h.host.as_str(), h.port),
            ("r1", "api.github.com", 443)
        );
        let res = json!({"event": "egress.resolved", "data": {"request_id": "r1", "decision": "expired"}});
        assert!(matches!(decider_msg(&res), Some(Msg::Resolved(id)) if id == "r1"));
        let rej =
            json!({"event": "egress.decider_rejected", "data": {"reason": "unknown workspace"}});
        assert!(
            matches!(decider_msg(&rej), Some(Msg::DeciderErr(e)) if e.contains("unknown workspace"))
        );
        assert!(decider_msg(&json!({"event": "workspace.started", "data": {}})).is_none());
    }

    #[test]
    fn held_requests_dedupe_and_clear() {
        let (mut g, _) = Gui::boot(Client::from_env().unwrap());
        let h = |id: &str| Held {
            id: id.into(),
            host: "h".into(),
            port: 443,
        };
        let _ = g.update(Msg::Loaded(
            0,
            Ok(vec![vec!["a".into(), "x".into(), "w1".into()]]),
        ));
        let _ = g.update(Msg::Select(0));
        // Replay after a reconnect repeats live holds.
        let _ = g.update(Msg::Held(h("r1")));
        let _ = g.update(Msg::Held(h("r1")));
        let _ = g.update(Msg::Held(h("r2")));
        assert_eq!(g.held.len(), 2);
        let _ = g.update(Msg::Resolved("r1".into()));
        assert_eq!(g.held, vec![h("r2")]);
        let _ = g.update(Msg::Decide("r2".into(), "deny", "once"));
        assert!(g.held.is_empty());
    }

    #[test]
    fn action_status_survives_a_refresh_and_load_errors_clear() {
        let (mut g, _) = Gui::boot(Client::from_env().unwrap());
        let _ = g.update(Msg::Done(Ok("start ok".into())));
        let _ = g.update(Msg::Loaded(0, Ok(vec![])));
        assert_eq!(g.status, "start ok");
        let _ = g.update(Msg::Loaded(0, Err("503: down".into())));
        assert_eq!(g.status, "503: down");
        let _ = g.update(Msg::Loaded(0, Ok(vec![])));
        assert!(g.status.is_empty());
        // A refused action is not a load error: it stays.
        let _ = g.update(Msg::Done(Err("start: 503 already running".into())));
        let _ = g.update(Msg::Loaded(0, Ok(vec![])));
        assert_eq!(g.status, "start: 503 already running");
    }
}
