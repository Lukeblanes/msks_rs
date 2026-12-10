//! `msks gui` (feature `gui`): a desktop window over the daemon API, built
//! with iced. Same tabs and rows as the TUI (`crate::tui`).

use crate::client::Client;
use crate::tui::{TABS, rows_from_json};
use hyper::Method;
use iced::widget::{Column, button, column, row, scrollable, text};
use iced::{Element, Subscription, Task};
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, Clone)]
pub enum Msg {
    Tab(usize),
    Tick,
    Loaded(usize, Result<Vec<Vec<String>>, String>),
    Select(usize),
    Act(&'static str),
    Done(Result<String, String>),
}

pub struct Gui {
    c: Arc<Client>,
    tab: usize,
    rows: Vec<Vec<String>>,
    sel: Option<usize>,
    /// The workspace picked on the first tab, by id: Start/Stop act on it
    /// and the egress tab shows its rules.
    ws: Option<String>,
    status: String,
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
            status: String::new(),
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
                self.refresh()
            }
            Msg::Tick => self.refresh(),
            Msg::Loaded(t, r) if t == self.tab => {
                match r {
                    Ok(rows) => {
                        self.rows = rows;
                        self.status.clear();
                    }
                    Err(e) => self.status = e,
                }
                Task::none()
            }
            Msg::Loaded(..) => Task::none(),
            Msg::Select(i) => {
                self.sel = Some(i);
                if self.tab == 0 {
                    self.ws = self.rows.get(i).map(|r| r[2].clone());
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
                self.status = r.unwrap_or_else(|e| e);
                self.refresh()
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
        let mut list = Column::new().spacing(2);
        for (i, r) in self.rows.iter().enumerate() {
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
        column![
            tabs,
            scrollable(list).height(iced::Length::Fill),
            actions,
            text(&self.status)
        ]
        .spacing(8)
        .padding(10)
        .into()
    }

    fn subscription(&self) -> Subscription<Msg> {
        iced::time::every(Duration::from_secs(3)).map(|_| Msg::Tick)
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
}
