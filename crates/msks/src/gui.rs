//! `msks gui` (feature `gui`): a desktop window over the daemon API, built
//! with iced. Same tabs and rows as the TUI (`crate::tui`), plus the egress
//! decider: while a workspace is selected the window registers as its
//! decider and shows held requests above the tabs. The Secrets tab mints,
//! renews, revokes and unlocks placeholders (the key is the CLI's
//! `MSKSC_IDENTITY_FILE`; its passphrase, if any, is asked in the window).
//! The Terminal tab runs `msks ssh` on the picked workspace in an embedded
//! terminal (`crate::guiterm`); keys go to it while the tab is open.
//! The Images tab lists the catalog (default marker, hash prefix, import
//! time), sets the default, removes an image after a confirmation and
//! imports an archive by a path the daemon can read.
//! The Workspaces tab shows each workspace's secret coverage (`all`: it
//! also takes the daemon-wide placeholders; `scoped`: only those minted
//! for it) and switches the selected one.
//! The window also unlocks by itself at start, like the Python GUI: quiet
//! when nothing is locked or no key is set, the passphrase asked at most
//! once per session, and one re-run when the daemon comes back.

use crate::client::Client;
use crate::guiterm::{self, TermEv};
use crate::secret::{Opened, open_pending, unlock_body};
use crate::tui::{TABS, rows_from_json};
use futures_util::StreamExt;
use hyper::Method;
use iced::futures::SinkExt;
use iced::widget::{Column, button, checkbox, row, scrollable, text, text_input};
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

/// The Terminal tab, after the TUI's four.
const TERM_TAB: usize = 4;

/// The passphrase prompt's input, focused when it appears.
const PASS_ID: &str = "unlock-passphrase";

/// The verdict buttons: label, decision, duration.
const VERDICTS: [(&str, &str, &str); 4] = [
    ("Allow once", "allow", "once"),
    ("Allow 15m", "allow", "15m"),
    ("Allow forever", "allow", "forever"),
    ("Deny", "deny", "once"),
];

/// The mint form on the Secrets tab.
#[derive(Debug, Clone, Default)]
pub struct MintForm {
    name: String,
    /// Destinations, comma or space separated.
    dests: String,
    value: String,
    /// Seconds; empty = no expiry.
    ttl: String,
    /// Cover only the selected workspace instead of all of the owner's.
    scoped: bool,
}

#[derive(Debug, Clone)]
pub enum Field {
    Name,
    Dests,
    Value,
    Ttl,
    RenewTtl,
    Passphrase,
    ImportPath,
}

#[derive(Debug, Clone)]
pub enum Msg {
    Tab(usize),
    Tick,
    Loaded(usize, Result<Vec<Vec<String>>, String>),
    Select(usize),
    Act(&'static str),
    /// Set the selected workspace's secret coverage (`all`/`scoped`).
    Coverage(&'static str),
    Done(Result<String, String>),
    Held(Held),
    Resolved(String),
    Decide(String, &'static str, &'static str),
    DeciderErr(String),
    Edit(Field, String),
    Scoped(bool),
    Mint,
    Minted(Result<(String, String), String>),
    CopySentinel,
    Renew,
    Revoke,
    RevokeConfirmed,
    RevokeCancel,
    /// The Unlock button; `UnlockPass` retries an ask with the typed
    /// passphrase.
    Unlock,
    UnlockPass,
    UnlockCancel,
    /// Images tab: make the picked image the default, remove it (after a
    /// confirmation), import an archive the daemon can read.
    MakeDefault,
    RemoveImage,
    RemoveImageConfirmed,
    RemoveImageCancel,
    ImportImage,
    /// An import ended (its own message: it clears the in-flight flag).
    Imported(Result<String, String>),
    /// Terminal tab: open `msks ssh` on the picked workspace, close it, its
    /// events, a key press (with its text), a paste (Ctrl+Shift+V).
    OpenTerm,
    CloseTerm,
    Term(TermEv),
    TermKey(
        iced::keyboard::Key,
        iced::keyboard::Modifiers,
        Option<String>,
    ),
    TermPasted(Option<String>),
    /// An unlock ended; `true` when it was the automatic one.
    Unlocked(bool, UnlockEnd),
}

/// How an unlock ask ended.
#[derive(Debug, Clone, PartialEq)]
pub enum UnlockEnd {
    /// The outcome line.
    Line(String),
    /// Nothing to do (nothing locked, no key set): said only when asked by
    /// hand.
    Quiet(String),
    /// The key at this path is encrypted and the ask carried no passphrase.
    NeedPass(String),
    /// `down`: the daemon did not answer, so the automatic ask runs again
    /// once it does.
    Failed { line: String, down: bool },
}

/// The automatic ask's answer once this session has asked for the
/// passphrase.
const SPENT_PROMPT: &str =
    "secrets stay locked: the passphrase was already asked this session; Unlock… asks again";

/// The mint request body, or what is missing.
fn mint_body(f: &MintForm, ws: Option<&str>) -> Result<Value, String> {
    let name = f.name.trim();
    if name.is_empty() {
        return Err("mint: name is empty".into());
    }
    let dests: Vec<&str> = f
        .dests
        .split([',', ' '])
        .map(str::trim)
        .filter(|d| !d.is_empty())
        .collect();
    if dests.is_empty() {
        return Err("mint: at least one destination".into());
    }
    if f.value.trim().is_empty() {
        return Err("mint: value is empty".into());
    }
    let mut b = json!({"name": name, "dests": dests, "value": f.value});
    if !f.ttl.trim().is_empty() {
        match f.ttl.trim().parse::<u64>() {
            Ok(t) if t > 0 => b["ttl_s"] = json!(t),
            _ => return Err("mint: TTL must be a whole number of seconds".into()),
        }
    }
    if f.scoped {
        let ws = ws.ok_or("mint: select a workspace on the Workspaces tab first")?;
        b["workspaces"] = json!([ws]);
    }
    Ok(b)
}

/// Workspaces tab rows: name, status, secret coverage, id (last).
fn workspace_rows(v: &Value) -> Vec<Vec<String>> {
    v.as_array()
        .into_iter()
        .flatten()
        .map(|w| {
            let s = |k: &str| w[k].as_str().unwrap_or("").to_string();
            vec![
                s("name"),
                s("status"),
                format!(
                    "secrets: {}",
                    w["secret_coverage"].as_str().unwrap_or("all")
                ),
                s("id"),
            ]
        })
        .collect()
}

/// An import stamp (`…T16:08:31.247+00:00`, always UTC) to the minute, or
/// `-` when the image predates stamps.
fn imported_cell(v: &Value) -> String {
    match v.as_str() {
        Some(s) if s.len() >= 16 && s.as_bytes()[10] == b'T' => {
            format!("{} {} UTC", &s[..10], &s[11..16])
        }
        _ => "-".into(),
    }
}

/// Images tab rows, by ref and, within one ref, newest import first (the
/// Python GUI's order): ref, default marker, hash prefix, import time, full
/// hash (last, hidden).
fn image_rows(v: &Value) -> Vec<Vec<String>> {
    let mut items: Vec<&Value> = v.as_array().into_iter().flatten().collect();
    // The stamps are one fixed UTC format, so they sort as text.
    items.sort_by(|a, b| b["imported"].as_str().cmp(&a["imported"].as_str()));
    let key = |r: &Value| {
        (
            r["name"].as_str().unwrap_or("").to_string(),
            r["version"].as_str().unwrap_or("").to_string(),
        )
    };
    items.sort_by_key(|r| key(r));
    items
        .into_iter()
        .map(|r| {
            let hash = r["hash"].as_str().unwrap_or("");
            vec![
                r["ref"]
                    .as_str()
                    .map_or_else(|| format!("{}:{}", key(r).0, key(r).1), str::to_string),
                if r["default"] == true { "default" } else { "-" }.into(),
                hash.chars().take(12).collect(),
                imported_cell(&r["imported"]),
                hash.to_string(),
            ]
        })
        .collect()
}

/// The coverage the toggle sets on a workspace whose row reads `cell`.
fn other_coverage(cell: &str) -> &'static str {
    if cell.ends_with("scoped") {
        "all"
    } else {
        "scoped"
    }
}

/// Secrets tab rows: scope/name, dests, expiry, lock state, id (last).
fn secret_rows(v: &Value) -> Vec<Vec<String>> {
    let strs = |a: &Value| -> Vec<String> {
        a.as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default()
    };
    v.as_array()
        .into_iter()
        .flatten()
        .map(|r| {
            let ws = strs(&r["workspaces"]);
            let scope = if ws.is_empty() {
                "*".into()
            } else {
                ws.join(",")
            };
            vec![
                format!("{scope}/{}", r["name"].as_str().unwrap_or("?")),
                strs(&r["dests"]).join(","),
                match r["expires_at"].as_str() {
                    Some(e) => format!("expires {}", e.get(..19).unwrap_or(e)),
                    None => "no expiry".into(),
                },
                if r["locked"] == true {
                    "locked"
                } else {
                    "open"
                }
                .into(),
                r["id"].to_string(),
            ]
        })
        .collect()
}

/// The unlock outcome line: what opened, what this key cannot open
/// (another operator's rows), what failed to parse (re-mint those).
fn unlock_line(o: &Opened) -> String {
    let mut l = if o.items.is_empty() {
        let n = o.left.len() + o.corrupt.len();
        format!("this key opens none of the {n} locked placeholder(s)")
    } else {
        let names: Vec<&str> = o.items.iter().map(|(_, n, _)| n.as_str()).collect();
        format!("unlocked: {}", names.join(", "))
    };
    if !o.left.is_empty() && !o.items.is_empty() {
        l += &format!("; still locked (not this key): {}", o.left.join(", "));
    }
    if !o.corrupt.is_empty() {
        l += &format!("; unreadable, re-mint: {}", o.corrupt.join(", "));
    }
    l
}

/// Whether `GET /secrets/pending` holds a row the daemon has no plaintext
/// for.
fn any_locked(pending: &Value) -> bool {
    pending
        .as_array()
        .into_iter()
        .flatten()
        .any(|r| r["unlocked"] != true && r["blobs"].as_array().is_some_and(|b| !b.is_empty()))
}

/// The unlock flow (the CLI's `msks secret unlock`): the pending rows
/// first, so a warm store reads no key file; an encrypted key without
/// `pass` ends in a passphrase prompt; then decrypt and upload.
async fn unlock_flow(c: Arc<Client>, pass: Option<String>) -> UnlockEnd {
    let failed = |line: String, down: bool| UnlockEnd::Failed {
        line: format!("unlock: {line}"),
        down,
    };
    let pending = match c
        .request(Method::GET, "/api/v1/secrets/pending", None)
        .await
    {
        Ok((st, v)) if st < 400 => v,
        Ok((st, v)) => return failed(format!("{st} {}", v["detail"]), false),
        Err(e) => return failed(e.to_string(), true),
    };
    if !any_locked(&pending) {
        return UnlockEnd::Quiet("nothing is locked".into());
    }
    let path = match crate::secret::identity_path() {
        Ok(p) => p,
        Err(e) => return UnlockEnd::Quiet(e.to_string()),
    };
    let key = match std::fs::read(&path) {
        Ok(k) => k,
        Err(e) => return failed(format!("cannot read {path}: {e}"), false),
    };
    match msks_age::key_is_encrypted(&key) {
        Ok(true) if pass.as_deref().is_none_or(str::is_empty) => {
            return UnlockEnd::NeedPass(path);
        }
        Ok(_) => {}
        Err(e) => return failed(format!("{path}: {e}"), false),
    }
    let opened = match tokio::task::spawn_blocking(move || open_pending(&pending, &key, pass)).await
    {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => return failed(e.to_string(), false),
        Err(e) => return failed(e.to_string(), false),
    };
    if !opened.items.is_empty() {
        match c
            .request(
                Method::POST,
                "/api/v1/secrets/unlock",
                Some(unlock_body(&opened.items)),
            )
            .await
        {
            Ok((st, _)) if st < 400 => {}
            Ok((st, v)) => return failed(format!("{st} {}", v["detail"]), false),
            Err(e) => return failed(e.to_string(), true),
        }
    }
    UnlockEnd::Line(unlock_line(&opened))
}

/// One API call whose outcome is a status line.
fn call_task(
    c: Arc<Client>,
    m: Method,
    path: String,
    body: Option<Value>,
    what: String,
) -> Task<Msg> {
    Task::perform(
        async move {
            match c.request(m, &path, body).await {
                Ok((st, _)) if st < 400 => Ok(format!("{what} ok")),
                Ok((st, v)) => Err(format!("{what}: {st} {}", v["detail"])),
                Err(e) => Err(format!("{what}: {e}")),
            }
        },
        Msg::Done,
    )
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
    mint: MintForm,
    /// The last minted sentinel; shown once, until the tab changes.
    sentinel: Option<String>,
    /// The picked secret by id (rows reorder on refresh).
    secret: Option<String>,
    renew_ttl: String,
    confirm_revoke: bool,
    /// The key file whose passphrase the window is asking for, while it asks.
    pass_for: Option<String>,
    /// Wiped after each attempt.
    passphrase: String,
    /// An unlock ask is out (one at a time).
    unlocking: bool,
    /// The ask out (or prompting) is the automatic one.
    unlock_auto: bool,
    /// This session already asked for the passphrase: the automatic ask
    /// does not ask again, the button does.
    pass_asked: bool,
    /// The automatic ask found the daemon down: run it again on the next
    /// good load.
    unlock_retry: bool,
    /// The picked image by full hash (rows reorder on refresh).
    image: Option<String>,
    confirm_remove_image: bool,
    /// The archive path for an import, as the daemon reads it.
    import_path: String,
    /// An import is out (one at a time; a big archive takes a while).
    importing: bool,
    /// The terminal and the workspace its shell is on.
    term: Option<(String, guiterm::Session)>,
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
        TERM_TAB => return None,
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
        } else if tab == 1 {
            secret_rows(&v)
        } else if tab == 0 {
            workspace_rows(&v)
        } else if tab == 2 {
            image_rows(&v)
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
        let mut g = Gui {
            c: Arc::new(c),
            tab: 0,
            rows: vec![],
            sel: None,
            ws: None,
            held: vec![],
            status: String::new(),
            status_err: false,
            mint: MintForm::default(),
            sentinel: None,
            secret: None,
            renew_ttl: "3600".into(),
            confirm_revoke: false,
            pass_for: None,
            passphrase: String::new(),
            unlocking: false,
            unlock_auto: false,
            pass_asked: false,
            unlock_retry: false,
            image: None,
            confirm_remove_image: false,
            import_path: String::new(),
            importing: false,
            term: None,
        };
        let t = Task::batch([g.refresh(), g.start_unlock(true, None)]);
        (g, t)
    }

    /// Send an unlock ask (`auto`: the automatic one), unless one is out.
    fn start_unlock(&mut self, auto: bool, pass: Option<String>) -> Task<Msg> {
        if self.unlocking {
            return Task::none();
        }
        self.unlocking = true;
        self.unlock_auto = auto;
        if !auto || pass.is_some() {
            self.status = "unlocking…".into();
            self.status_err = false;
        }
        Task::perform(unlock_flow(self.c.clone(), pass), move |e| {
            Msg::Unlocked(auto, e)
        })
    }

    /// The picked image's row (ref, default, prefix, imported, hash).
    fn picked_image(&self) -> Option<&Vec<String>> {
        self.rows.iter().find(|r| r.last() == self.image.as_ref())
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
                self.sentinel = None;
                self.secret = None;
                self.confirm_revoke = false;
                self.image = None;
                self.confirm_remove_image = false;
                self.refresh()
            }
            Msg::Tick => self.refresh(),
            Msg::Loaded(t, r) if t == self.tab => {
                match r {
                    Ok(rows) => {
                        self.rows = rows;
                        // A secret that expired or was revoked elsewhere.
                        if t == 1 && !self.rows.iter().any(|r| r.last() == self.secret.as_ref()) {
                            self.secret = None;
                            self.confirm_revoke = false;
                        }
                        // An image removed elsewhere.
                        if t == 2 && !self.rows.iter().any(|r| r.last() == self.image.as_ref()) {
                            self.image = None;
                            self.confirm_remove_image = false;
                        }
                        if self.status_err {
                            self.status.clear();
                            self.status_err = false;
                        }
                        // The daemon answers again: the armed re-run, once.
                        if std::mem::take(&mut self.unlock_retry) && !self.pass_asked {
                            return self.start_unlock(true, None);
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
                    let ws = self.rows.get(i).and_then(|r| r.last().cloned());
                    if ws != self.ws {
                        // The decider subscription follows the selection.
                        self.held.clear();
                    }
                    self.ws = ws;
                }
                if self.tab == 1 {
                    self.secret = self.rows.get(i).and_then(|r| r.last().cloned());
                    self.confirm_revoke = false;
                }
                if self.tab == 2 {
                    self.image = self.rows.get(i).and_then(|r| r.last().cloned());
                    self.confirm_remove_image = false;
                }
                Task::none()
            }
            Msg::Act(verb) => {
                let Some(id) = self.ws.clone() else {
                    return Task::none();
                };
                let p = format!("/api/v1/workspaces/{id}/{verb}");
                call_task(self.c.clone(), Method::POST, p, None, verb.into())
            }
            Msg::Coverage(v) => {
                let Some(id) = self.ws.clone() else {
                    return Task::none();
                };
                let p = format!("/api/v1/workspaces/{id}/secret-coverage");
                let body = json!({"secret_coverage": v});
                call_task(
                    self.c.clone(),
                    Method::PUT,
                    p,
                    Some(body),
                    format!("coverage {v}"),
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
                let p = format!("/api/v1/workspaces/{ws}/egress/requests/{rid}");
                let body = json!({"decision": decision, "duration": duration});
                let what = format!("{decision} {duration}");
                call_task(self.c.clone(), Method::POST, p, Some(body), what)
            }
            Msg::Edit(f, v) => {
                *match f {
                    Field::Name => &mut self.mint.name,
                    Field::Dests => &mut self.mint.dests,
                    Field::Value => &mut self.mint.value,
                    Field::Ttl => &mut self.mint.ttl,
                    Field::RenewTtl => &mut self.renew_ttl,
                    Field::Passphrase => &mut self.passphrase,
                    Field::ImportPath => &mut self.import_path,
                } = v;
                Task::none()
            }
            Msg::Scoped(b) => {
                self.mint.scoped = b;
                Task::none()
            }
            Msg::Mint => {
                let body = match mint_body(&self.mint, self.ws.as_deref()) {
                    Ok(b) => b,
                    Err(e) => {
                        self.status = e;
                        self.status_err = false;
                        return Task::none();
                    }
                };
                let c = self.c.clone();
                Task::perform(
                    async move {
                        match c.request(Method::POST, "/api/v1/secrets", Some(body)).await {
                            Ok((st, v)) if st < 400 => Ok((
                                v["name"].as_str().unwrap_or("").to_string(),
                                v["sentinel"].as_str().unwrap_or("").to_string(),
                            )),
                            Ok((st, v)) => Err(format!("mint: {st} {}", v["detail"])),
                            Err(e) => Err(format!("mint: {e}")),
                        }
                    },
                    Msg::Minted,
                )
            }
            Msg::Minted(r) => {
                self.status_err = false;
                match r {
                    Ok((name, sentinel)) => {
                        // The value leaves the window as soon as it is stored.
                        self.mint = MintForm {
                            scoped: self.mint.scoped,
                            ..Default::default()
                        };
                        self.status = format!("minted {name}; the sentinel is shown once");
                        self.sentinel = Some(sentinel);
                    }
                    Err(e) => self.status = e,
                }
                self.refresh()
            }
            Msg::CopySentinel => match &self.sentinel {
                Some(s) => iced::clipboard::write(s.clone()),
                None => Task::none(),
            },
            Msg::Renew => {
                let Some(id) = self.secret.clone() else {
                    return Task::none();
                };
                let ttl = match self.renew_ttl.trim().parse::<u64>() {
                    Ok(t) if t > 0 => t,
                    _ => {
                        self.status = "renew: TTL must be a whole number of seconds".into();
                        self.status_err = false;
                        return Task::none();
                    }
                };
                let p = format!("/api/v1/secrets/{id}/renew");
                call_task(
                    self.c.clone(),
                    Method::POST,
                    p,
                    Some(json!({"ttl_s": ttl})),
                    "renew".into(),
                )
            }
            Msg::Revoke => {
                self.confirm_revoke = self.secret.is_some();
                Task::none()
            }
            Msg::RevokeCancel => {
                self.confirm_revoke = false;
                Task::none()
            }
            Msg::RevokeConfirmed => {
                self.confirm_revoke = false;
                let Some(id) = self.secret.take() else {
                    return Task::none();
                };
                let p = format!("/api/v1/secrets/{id}");
                call_task(self.c.clone(), Method::DELETE, p, None, "revoke".into())
            }
            Msg::MakeDefault => {
                let Some(row) = self.picked_image() else {
                    return Task::none();
                };
                if row[1] == "default" {
                    self.status = format!("{} is already the default", row[0]);
                    self.status_err = false;
                    return Task::none();
                }
                // By full hash, like the Python GUI: a ref can name several
                // builds.
                let body = json!({"ref": row[4]});
                let what = format!("default {}", row[0]);
                call_task(
                    self.c.clone(),
                    Method::POST,
                    "/api/v1/images/default".into(),
                    Some(body),
                    what,
                )
            }
            Msg::RemoveImage => {
                self.confirm_remove_image = self.image.is_some();
                Task::none()
            }
            Msg::RemoveImageCancel => {
                self.confirm_remove_image = false;
                Task::none()
            }
            Msg::RemoveImageConfirmed => {
                self.confirm_remove_image = false;
                // The pick stays: a refusal (in use) keeps it, and the next
                // load drops a removed image.
                let Some(row) = self.picked_image().cloned() else {
                    return Task::none();
                };
                let p = format!("/api/v1/images/{}", row[4]);
                call_task(
                    self.c.clone(),
                    Method::DELETE,
                    p,
                    None,
                    format!("remove {}", row[0]),
                )
            }
            Msg::ImportImage => {
                let path = self.import_path.trim().to_string();
                if self.importing {
                    return Task::none();
                }
                if path.is_empty() {
                    self.status = "import: archive path is empty".into();
                    self.status_err = false;
                    return Task::none();
                }
                self.importing = true;
                self.status = format!("importing {path}…");
                self.status_err = false;
                let c = self.c.clone();
                Task::perform(
                    async move {
                        let body = json!({"source": path});
                        match c.request(Method::POST, "/api/v1/images", Some(body)).await {
                            Ok((st, v)) if st < 400 => Ok(format!(
                                "imported {} ({})",
                                v["ref"].as_str().unwrap_or("?"),
                                v["hash"]
                                    .as_str()
                                    .unwrap_or("")
                                    .chars()
                                    .take(12)
                                    .collect::<String>()
                            )),
                            Ok((st, v)) => Err(format!("import: {st} {}", v["detail"])),
                            Err(e) => Err(format!("import: {e}")),
                        }
                    },
                    Msg::Imported,
                )
            }
            Msg::Imported(r) => {
                self.importing = false;
                if r.is_ok() {
                    self.import_path.clear();
                }
                self.status_err = false;
                self.status = r.unwrap_or_else(|e| e);
                self.refresh()
            }
            Msg::OpenTerm => {
                let Some(ws) = self.ws.clone() else {
                    return Task::none();
                };
                // This same binary's `msks ssh`, as the Python GUI runs its
                // own; MSKSC_URL and the token come along in the env.
                let exe = match std::env::current_exe() {
                    Ok(e) => e.to_string_lossy().into_owned(),
                    Err(e) => {
                        self.status = format!("terminal: {e}");
                        return Task::none();
                    }
                };
                let argv = [exe, "ssh".into(), ws.clone()];
                match guiterm::Session::spawn(&argv, 80, 24) {
                    Ok((s, rx)) => {
                        self.term = Some((ws.clone(), s));
                        self.status = format!("shell on {ws}");
                        self.status_err = false;
                        Task::run(rx, Msg::Term)
                    }
                    Err(e) => {
                        self.status = format!("terminal: {e}");
                        Task::none()
                    }
                }
            }
            Msg::CloseTerm => {
                // Dropping the session hangs up on the child.
                if let Some((ws, _)) = self.term.take() {
                    self.status = format!("closed the shell on {ws}");
                    self.status_err = false;
                }
                Task::none()
            }
            Msg::Term(ev) => {
                if let Some((ws, s)) = &mut self.term {
                    let ended = ev == TermEv::Exit && !s.exited;
                    s.on_event(ev);
                    if ended {
                        self.status = format!("the shell on {ws} ended");
                        self.status_err = false;
                    }
                }
                Task::none()
            }
            Msg::TermKey(key, mods, text) => {
                let Some((_, s)) = self.term.as_ref().filter(|_| self.tab == TERM_TAB) else {
                    return Task::none();
                };
                let paste = mods.control()
                    && mods.shift()
                    && matches!(&key, iced::keyboard::Key::Character(c) if c.eq_ignore_ascii_case("v"));
                if paste {
                    return iced::clipboard::read().map(Msg::TermPasted);
                }
                if let Some(b) = guiterm::key_bytes(&key, mods, text.as_deref(), s.app_cursor()) {
                    s.write(b);
                }
                Task::none()
            }
            Msg::TermPasted(t) => {
                if let (Some(t), Some((_, s))) = (t, &self.term) {
                    s.write(guiterm::paste_bytes(&t, s.bracketed_paste()));
                }
                Task::none()
            }
            Msg::Unlock => {
                if self.pass_for.is_some() {
                    return Task::none();
                }
                self.start_unlock(false, None)
            }
            Msg::UnlockPass => {
                if self.passphrase.is_empty() {
                    return Task::none();
                }
                let pass = std::mem::take(&mut self.passphrase);
                self.pass_for = None;
                self.start_unlock(self.unlock_auto, Some(pass))
            }
            Msg::UnlockCancel => {
                self.pass_for = None;
                self.passphrase.clear();
                self.status = "unlock cancelled; secrets stay locked".into();
                self.status_err = false;
                Task::none()
            }
            Msg::Unlocked(auto, end) => {
                self.unlocking = false;
                self.passphrase.clear();
                match end {
                    UnlockEnd::Line(l) => {
                        self.status = l;
                        self.status_err = false;
                        return self.refresh();
                    }
                    UnlockEnd::Quiet(l) => {
                        if !auto {
                            self.status = l;
                            self.status_err = false;
                        }
                    }
                    UnlockEnd::NeedPass(_) if auto && self.pass_asked => {
                        self.status = SPENT_PROMPT.into();
                        self.status_err = false;
                    }
                    UnlockEnd::NeedPass(path) => {
                        self.pass_asked = true;
                        self.unlock_auto = auto;
                        self.pass_for = Some(path);
                        self.status = "the key asks for its passphrase".into();
                        self.status_err = false;
                        return text_input::focus(PASS_ID);
                    }
                    UnlockEnd::Failed { line, down } => {
                        if auto && down && !self.pass_asked {
                            self.unlock_retry = true;
                        }
                        self.status = line;
                        self.status_err = false;
                    }
                }
                Task::none()
            }
        }
    }

    pub fn view(&self) -> Element<'_, Msg> {
        let tabs =
            TABS.iter()
                .chain(&["Terminal"])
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
        // The passphrase prompt stands above the tabs: the automatic unlock
        // asks from whatever tab is open.
        let prompt = self.pass_for.as_ref().map(|path| {
            row![
                text(format!("Unlock secrets: passphrase for {path}:")),
                text_input("passphrase", &self.passphrase)
                    .id(PASS_ID)
                    .secure(true)
                    .on_input(|v| Msg::Edit(Field::Passphrase, v))
                    .on_submit(Msg::UnlockPass),
                button("Unlock").on_press(Msg::UnlockPass),
                button("Cancel").on_press(Msg::UnlockCancel),
            ]
            .spacing(6)
            .align_y(iced::Alignment::Center)
        });
        let mut list = Column::new().spacing(2);
        if self.tab == 3 {
            // Rules as read-only JSON lines.
            for r in &self.rows {
                list = list.push(text(r.join("")).font(iced::Font::MONOSPACE));
            }
        }
        for (i, r) in self.rows.iter().enumerate().filter(|_| self.tab != 3) {
            let line = r[..r.len() - usize::from(self.tab == 1 || self.tab == 2)].join("   ");
            let picked = if self.tab == 1 {
                self.secret.is_some() && r.last() == self.secret.as_ref()
            } else if self.tab == 2 {
                self.image.is_some() && r.last() == self.image.as_ref()
            } else {
                self.sel == Some(i)
            };
            let line = if picked {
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
            // The picked workspace's row says which way the toggle goes.
            let cov = self
                .rows
                .iter()
                .find(|r| r.last() == self.ws.as_ref())
                .map(|r| other_coverage(&r[2]));
            let label = match cov {
                Some("all") => "Take all secrets",
                _ => "Only scoped secrets",
            };
            actions = actions.push(button(label).on_press_maybe(cov.map(Msg::Coverage)));
        }
        if self.tab == 2 {
            let picked = self.image.is_some();
            actions = match self.picked_image().filter(|_| self.confirm_remove_image) {
                Some(r) => actions
                    .push(text(format!("Remove {} from the catalog?", r[0])))
                    .push(button("Yes, remove").on_press(Msg::RemoveImageConfirmed))
                    .push(button("Cancel").on_press(Msg::RemoveImageCancel)),
                None => actions
                    .push(button("Make default").on_press_maybe(picked.then_some(Msg::MakeDefault)))
                    .push(button("Remove").on_press_maybe(picked.then_some(Msg::RemoveImage)))
                    .push(
                        text_input("archive path on the daemon's host", &self.import_path)
                            .on_input(|v| Msg::Edit(Field::ImportPath, v))
                            .on_submit(Msg::ImportImage),
                    )
                    .push(
                        button("Import")
                            .on_press_maybe((!self.importing).then_some(Msg::ImportImage)),
                    ),
            };
        }
        let mut secrets = Column::new().spacing(6);
        if self.tab == 1 {
            let picked = self.secret.is_some();
            actions = if self.confirm_revoke {
                actions
                    .push(text("Revoke the selected placeholder?"))
                    .push(button("Yes, revoke").on_press(Msg::RevokeConfirmed))
                    .push(button("Cancel").on_press(Msg::RevokeCancel))
            } else {
                actions
                    .push(
                        text_input("seconds", &self.renew_ttl)
                            .on_input(|v| Msg::Edit(Field::RenewTtl, v))
                            .width(100),
                    )
                    .push(button("Renew").on_press_maybe(picked.then_some(Msg::Renew)))
                    .push(button("Revoke").on_press_maybe(picked.then_some(Msg::Revoke)))
                    .push(button("Unlock…").on_press_maybe(
                        (self.pass_for.is_none() && !self.unlocking).then_some(Msg::Unlock),
                    ))
            };
            let f = &self.mint;
            let scope = match &self.ws {
                Some(w) => format!("Only workspace {w}"),
                None => "Only the selected workspace (none selected)".into(),
            };
            secrets = secrets
                .push(text("Mint a placeholder"))
                .push(
                    row![
                        text_input("NAME", &f.name).on_input(|v| Msg::Edit(Field::Name, v)),
                        text_input("api.example.com, .example.org", &f.dests)
                            .on_input(|v| Msg::Edit(Field::Dests, v)),
                        text_input("TTL s (empty: none)", &f.ttl)
                            .on_input(|v| Msg::Edit(Field::Ttl, v))
                            .width(160),
                    ]
                    .spacing(6),
                )
                .push(
                    row![
                        text_input("secret value", &f.value)
                            .secure(true)
                            .on_input(|v| Msg::Edit(Field::Value, v))
                            .on_submit(Msg::Mint),
                        checkbox(scope, f.scoped).on_toggle(Msg::Scoped),
                        button("Mint").on_press(Msg::Mint),
                    ]
                    .spacing(6)
                    .align_y(iced::Alignment::Center),
                );
            if let Some(snt) = &self.sentinel {
                secrets = secrets.push(
                    row![
                        text("sentinel:"),
                        text(snt).font(iced::Font::MONOSPACE),
                        button("Copy").on_press(Msg::CopySentinel),
                    ]
                    .spacing(6)
                    .align_y(iced::Alignment::Center),
                );
            }
        }
        Column::new()
            .push_maybe(prompt)
            .push_maybe((!self.held.is_empty()).then_some(held))
            .push(tabs)
            .push(if self.tab == TERM_TAB {
                self.terminal()
            } else {
                scrollable(list).height(iced::Length::Fill).into()
            })
            .push(actions)
            .push_maybe((self.tab == 1).then_some(secrets))
            .push(text(&self.status))
            .spacing(8)
            .padding(10)
            .into()
    }

    /// The Terminal tab: the open shell, or the way to open one.
    fn terminal(&self) -> Element<'_, Msg> {
        match &self.term {
            Some((ws, s)) => {
                let head = if s.title.is_empty() {
                    format!("msks ssh {ws}")
                } else {
                    format!("{ws}: {}", s.title)
                };
                Column::new()
                    .push(
                        row![text(head), button("Close").on_press(Msg::CloseTerm)]
                            .spacing(8)
                            .align_y(iced::Alignment::Center),
                    )
                    .push(s.view())
                    .spacing(6)
                    .height(iced::Length::Fill)
                    .into()
            }
            None => {
                let what = match &self.ws {
                    Some(w) => format!("Open a shell on workspace {w} (msks ssh)."),
                    None => "Pick a workspace on the Workspaces tab first.".into(),
                };
                Column::new()
                    .push(text(what))
                    .push(
                        button("Open shell")
                            .on_press_maybe(self.ws.is_some().then_some(Msg::OpenTerm)),
                    )
                    .spacing(8)
                    .height(iced::Length::Fill)
                    .into()
            }
        }
    }

    fn subscription(&self) -> Subscription<Msg> {
        let tick = iced::time::every(Duration::from_secs(3)).map(|_| Msg::Tick);
        let mut subs = vec![tick];
        if let Some(ws) = &self.ws {
            subs.push(Subscription::run_with_id(
                ws.clone(),
                decider(self.c.clone(), ws.clone()),
            ));
        }
        // Keys go to the shell while its tab is open.
        if self.tab == TERM_TAB && self.term.is_some() {
            subs.push(iced::event::listen_with(|e, _, _| match e {
                iced::Event::Keyboard(iced::keyboard::Event::KeyPressed {
                    key,
                    modifiers,
                    text,
                    ..
                }) => Some(Msg::TermKey(key, modifiers, text.map(|t| t.to_string()))),
                _ => None,
            }));
        }
        Subscription::batch(subs)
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

    fn form(name: &str, dests: &str, value: &str, ttl: &str, scoped: bool) -> MintForm {
        MintForm {
            name: name.into(),
            dests: dests.into(),
            value: value.into(),
            ttl: ttl.into(),
            scoped,
        }
    }

    #[test]
    fn mint_body_checks_and_shapes_the_request() {
        let b = mint_body(
            &form(" GH ", "api.github.com, .github.io", "v", "", false),
            None,
        )
        .unwrap();
        assert_eq!(
            b,
            json!({"name": "GH", "dests": ["api.github.com", ".github.io"], "value": "v"})
        );
        let b = mint_body(&form("GH", "a.com", "v", "60", true), Some("w1")).unwrap();
        assert_eq!(
            (b["ttl_s"].clone(), b["workspaces"].clone()),
            (json!(60), json!(["w1"]))
        );
        for (f, ws, err) in [
            (form("", "a.com", "v", "", false), None, "name"),
            (form("GH", " , ", "v", "", false), None, "destination"),
            (form("GH", "a.com", "  ", "", false), None, "value"),
            (form("GH", "a.com", "v", "0", false), None, "TTL"),
            (form("GH", "a.com", "v", "1h", false), None, "TTL"),
            (
                form("GH", "a.com", "v", "", true),
                None,
                "select a workspace",
            ),
        ] {
            let e = mint_body(&f, ws).unwrap_err();
            assert!(e.contains(err), "{e}");
        }
    }

    #[test]
    fn image_rows_sort_by_ref_then_newest_and_carry_the_hash_last() {
        let v = json!([
            {"hash": "bbbbbbbbbbbbbbbbbb", "name": "deb", "version": "12", "ref": "deb:12",
             "default": false, "imported": "2026-12-01T10:00:00.000000+00:00"},
            {"hash": "cccccccccccccccccc", "name": "deb", "version": "12", "ref": "deb:12",
             "default": true, "imported": "2026-12-09T16:08:31.247336+00:00"},
            {"hash": "aaaaaaaaaaaaaaaaaa", "name": "alp", "version": "3", "ref": "alp:3",
             "default": false, "imported": null},
        ]);
        let rows = image_rows(&v);
        let order: Vec<&str> = rows.iter().map(|r| r[4].as_str()).collect();
        assert_eq!(
            order,
            [
                "aaaaaaaaaaaaaaaaaa",
                "cccccccccccccccccc",
                "bbbbbbbbbbbbbbbbbb"
            ]
        );
        assert_eq!(
            rows[0],
            ["alp:3", "-", "aaaaaaaaaaaa", "-", "aaaaaaaaaaaaaaaaaa"]
        );
        assert_eq!(rows[1][1], "default");
        assert_eq!(rows[1][3], "2026-12-09 16:08 UTC");
    }

    #[test]
    fn image_actions_need_a_pick_and_remove_asks_first() {
        let (mut g, _) = Gui::boot(Client::from_env().unwrap());
        let _ = g.update(Msg::Tab(2));
        let row = |r: &str, d: &str, h: &str| {
            vec![r.into(), d.into(), h[..4].into(), "-".into(), h.into()]
        };
        let _ = g.update(Msg::Loaded(
            2,
            Ok(vec![
                row("a:1", "default", "h1h1h1"),
                row("b:1", "-", "h2h2h2"),
            ]),
        ));
        let _ = g.update(Msg::RemoveImage);
        assert!(!g.confirm_remove_image, "nothing picked");
        let _ = g.update(Msg::Select(0));
        assert_eq!(g.image.as_deref(), Some("h1h1h1"));
        let _ = g.update(Msg::MakeDefault);
        assert_eq!(g.status, "a:1 is already the default");
        let _ = g.update(Msg::RemoveImage);
        assert!(g.confirm_remove_image);
        let _ = g.update(Msg::RemoveImageCancel);
        assert!(!g.confirm_remove_image);
        // Removed elsewhere: the pick and the question go.
        let _ = g.update(Msg::RemoveImage);
        let _ = g.update(Msg::Loaded(2, Ok(vec![row("b:1", "-", "h2h2h2")])));
        assert_eq!(g.image, None);
        assert!(!g.confirm_remove_image);
        // An empty path is refused before anything is sent.
        let _ = g.update(Msg::ImportImage);
        assert_eq!(g.status, "import: archive path is empty");
        assert!(!g.importing);
    }

    #[test]
    fn workspace_rows_show_coverage_and_carry_the_id_last() {
        let v = json!([
            {"id": "w1", "name": "a", "status": "running", "secret_coverage": "scoped"},
            {"id": "w2", "name": "b", "status": "stopped", "secret_coverage": "all"},
            {"id": "w3", "name": "c", "status": "stopped"},
        ]);
        let rows = workspace_rows(&v);
        assert_eq!(rows[0], ["a", "running", "secrets: scoped", "w1"]);
        assert_eq!(rows[1][2], "secrets: all");
        assert_eq!(rows[2][2], "secrets: all", "the daemon's default");
        assert_eq!(other_coverage(&rows[0][2]), "all");
        assert_eq!(other_coverage(&rows[1][2]), "scoped");
    }

    #[test]
    fn selecting_a_workspace_keeps_its_id_not_its_coverage() {
        let (mut g, _) = Gui::boot(Client::from_env().unwrap());
        let row =
            |n: &str, id: &str| vec![n.into(), "stopped".into(), "secrets: all".into(), id.into()];
        let _ = g.update(Msg::Loaded(0, Ok(vec![row("a", "w1"), row("b", "w2")])));
        let _ = g.update(Msg::Select(1));
        assert_eq!(g.ws.as_deref(), Some("w2"));
    }

    #[test]
    fn secret_rows_carry_the_id_last() {
        let v = json!([
            {"id": 2, "name": "GH", "workspaces": [], "dests": ["api.github.com"],
             "expires_at": "2026-12-10T16:22:10.683763", "locked": false},
            {"id": 3, "name": "K", "workspaces": ["w1"], "dests": ["a", "b"],
             "expires_at": null, "locked": true},
        ]);
        assert_eq!(
            secret_rows(&v),
            vec![
                vec![
                    "*/GH",
                    "api.github.com",
                    "expires 2026-12-10T16:22:10",
                    "open",
                    "2"
                ],
                vec!["w1/K", "a,b", "no expiry", "locked", "3"],
            ]
        );
    }

    #[test]
    fn secret_pick_follows_the_id_and_revoke_asks_first() {
        let (mut g, _) = Gui::boot(Client::from_env().unwrap());
        let row = |id: &str| {
            vec![
                "*/n".to_string(),
                "d".into(),
                "no expiry".into(),
                "open".into(),
                id.into(),
            ]
        };
        let _ = g.update(Msg::Tab(1));
        let _ = g.update(Msg::Revoke);
        assert!(!g.confirm_revoke, "nothing picked");
        let _ = g.update(Msg::Loaded(1, Ok(vec![row("2"), row("3")])));
        let _ = g.update(Msg::Select(1));
        assert_eq!(g.secret.as_deref(), Some("3"));
        // A refresh that reorders rows keeps the same secret.
        let _ = g.update(Msg::Loaded(1, Ok(vec![row("3"), row("2")])));
        assert_eq!(g.secret.as_deref(), Some("3"));
        // Gone from the list (expired, revoked elsewhere): unpicked.
        let _ = g.update(Msg::Revoke);
        let _ = g.update(Msg::Loaded(1, Ok(vec![row("2")])));
        assert!(g.secret.is_none() && !g.confirm_revoke);
        let _ = g.update(Msg::Loaded(1, Ok(vec![row("2"), row("3")])));
        let _ = g.update(Msg::Select(1));
        let _ = g.update(Msg::Revoke);
        assert!(g.confirm_revoke);
        let _ = g.update(Msg::RevokeCancel);
        assert!(!g.confirm_revoke);
        assert_eq!(g.secret.as_deref(), Some("3"));
        let _ = g.update(Msg::Revoke);
        let _ = g.update(Msg::RevokeConfirmed);
        assert!(!g.confirm_revoke && g.secret.is_none());
    }

    #[test]
    fn minting_clears_the_value_and_shows_the_sentinel_until_tab_change() {
        let (mut g, _) = Gui::boot(Client::from_env().unwrap());
        let _ = g.update(Msg::Tab(1));
        g.mint = form("GH", "a.com", "ghp_x", "60", true);
        let _ = g.update(Msg::Minted(Ok(("GH".into(), "mskssec2_abc".into()))));
        assert_eq!((g.mint.value.as_str(), g.mint.name.as_str()), ("", ""));
        assert!(g.mint.scoped, "the scope choice is kept");
        assert_eq!(g.sentinel.as_deref(), Some("mskssec2_abc"));
        let _ = g.update(Msg::Tab(0));
        assert!(g.sentinel.is_none());
        // A failed mint keeps what was typed.
        let _ = g.update(Msg::Tab(1));
        g.mint = form("GH", "a.com", "ghp_x", "", false);
        let _ = g.update(Msg::Minted(Err("mint: 422 no key".into())));
        assert_eq!(g.mint.value, "ghp_x");
        assert_eq!(g.status, "mint: 422 no key");
    }

    #[test]
    fn unlock_line_names_what_opened_and_what_did_not() {
        let o = |items: &[&str], left: &[&str], corrupt: &[&str]| Opened {
            items: items
                .iter()
                .map(|n| (json!(1), n.to_string(), "v".into()))
                .collect(),
            left: left.iter().map(|s| s.to_string()).collect(),
            corrupt: corrupt.iter().map(|s| s.to_string()).collect(),
        };
        assert_eq!(
            unlock_line(&o(&["*/GH", "w1/K"], &["*/X"], &[])),
            "unlocked: */GH, w1/K; still locked (not this key): */X"
        );
        assert_eq!(
            unlock_line(&o(&[], &["*/X"], &["*/B"])),
            "this key opens none of the 2 locked placeholder(s); unreadable, re-mint: */B"
        );
    }

    #[test]
    fn only_rows_with_ciphertext_and_no_plaintext_count_as_locked() {
        assert!(!any_locked(&json!([])));
        assert!(!any_locked(&json!([{"unlocked": true, "blobs": [{}]}])));
        assert!(!any_locked(&json!([{"unlocked": false, "blobs": []}])));
        assert!(any_locked(&json!([{"unlocked": false, "blobs": [{}]}])));
    }

    fn need(p: &str) -> UnlockEnd {
        UnlockEnd::NeedPass(p.into())
    }

    fn down() -> UnlockEnd {
        UnlockEnd::Failed {
            line: "unlock: connection refused".into(),
            down: true,
        }
    }

    #[test]
    fn the_passphrase_prompt_is_wiped_after_use_and_stays_across_tabs() {
        let (mut g, _) = Gui::boot(Client::from_env().unwrap());
        assert!(g.unlocking, "boot sends the automatic ask");
        let _ = g.update(Msg::Unlocked(
            true,
            UnlockEnd::Quiet("nothing is locked".into()),
        ));
        let _ = g.update(Msg::Tab(1));
        let _ = g.update(Msg::Unlock);
        let _ = g.update(Msg::Unlocked(false, need("/k/id")));
        assert_eq!(g.pass_for.as_deref(), Some("/k/id"));
        // Enter with nothing typed does nothing.
        let _ = g.update(Msg::UnlockPass);
        assert!(g.pass_for.is_some());
        // The prompt is a banner: switching tabs keeps it.
        let _ = g.update(Msg::Edit(Field::Passphrase, "hunter22".into()));
        let _ = g.update(Msg::Tab(0));
        assert_eq!(g.pass_for.as_deref(), Some("/k/id"));
        let _ = g.update(Msg::UnlockPass);
        assert!(g.pass_for.is_none() && g.passphrase.is_empty() && g.unlocking);
        let wrong = UnlockEnd::Failed {
            line: "unlock: the private key's passphrase is wrong".into(),
            down: false,
        };
        let _ = g.update(Msg::Unlocked(false, wrong));
        assert!(g.status.contains("passphrase is wrong") && !g.unlocking);
        let _ = g.update(Msg::Unlock);
        let _ = g.update(Msg::Unlocked(false, need("/k/id")));
        let _ = g.update(Msg::Edit(Field::Passphrase, "half".into()));
        let _ = g.update(Msg::UnlockCancel);
        assert!(g.pass_for.is_none() && g.passphrase.is_empty());
    }

    #[test]
    fn the_automatic_unlock_is_quiet_and_asks_the_passphrase_once() {
        let (mut g, _) = Gui::boot(Client::from_env().unwrap());
        // Nothing locked, or no key set: nothing said.
        let _ = g.update(Msg::Unlocked(
            true,
            UnlockEnd::Quiet("nothing is locked".into()),
        ));
        assert!(g.status.is_empty() && !g.unlocking);
        // By hand the same end is said.
        let _ = g.update(Msg::Unlock);
        assert!(g.unlocking);
        let _ = g.update(Msg::Unlock);
        let _ = g.update(Msg::Unlocked(
            false,
            UnlockEnd::Quiet("nothing is locked".into()),
        ));
        assert_eq!(g.status, "nothing is locked");
        // The automatic ask prompts, from any tab.
        let _ = g.update(Msg::Unlocked(true, need("/k/id")));
        assert_eq!((g.tab, g.pass_for.as_deref()), (0, Some("/k/id")));
        let _ = g.update(Msg::UnlockCancel);
        // Asked once: a later automatic ask does not prompt again.
        let _ = g.update(Msg::Unlocked(true, need("/k/id")));
        assert!(g.pass_for.is_none());
        assert_eq!(g.status, SPENT_PROMPT);
        // The button still does.
        let _ = g.update(Msg::Unlocked(false, need("/k/id")));
        assert_eq!(g.pass_for.as_deref(), Some("/k/id"));
        // An unlock that opened something says so.
        let _ = g.update(Msg::Edit(Field::Passphrase, "pw".into()));
        let _ = g.update(Msg::UnlockPass);
        let _ = g.update(Msg::Unlocked(
            false,
            UnlockEnd::Line("unlocked: */GH".into()),
        ));
        assert_eq!(g.status, "unlocked: */GH");
    }

    #[test]
    fn a_daemon_outage_arms_one_automatic_rerun() {
        let (mut g, _) = Gui::boot(Client::from_env().unwrap());
        let _ = g.update(Msg::Unlocked(true, down()));
        assert!(g.unlock_retry && g.status.contains("connection refused"));
        // Loads that fail do not fire it; the first good one does, once.
        let _ = g.update(Msg::Loaded(0, Err("down".into())));
        assert!(g.unlock_retry && !g.unlocking);
        let _ = g.update(Msg::Loaded(0, Ok(vec![])));
        assert!(!g.unlock_retry && g.unlocking);
        let _ = g.update(Msg::Unlocked(
            true,
            UnlockEnd::Quiet("nothing is locked".into()),
        ));
        let _ = g.update(Msg::Loaded(0, Ok(vec![])));
        assert!(!g.unlocking);
        // By hand, or after a refusal, nothing is armed.
        let _ = g.update(Msg::Unlock);
        let _ = g.update(Msg::Unlocked(false, down()));
        assert!(!g.unlock_retry);
        let refused = UnlockEnd::Failed {
            line: "unlock: 403".into(),
            down: false,
        };
        let _ = g.update(Msg::Unlocked(true, refused));
        assert!(!g.unlock_retry);
        // Once the prompt was spent, an outage arms nothing either.
        let _ = g.update(Msg::Unlocked(true, need("/k/id")));
        let _ = g.update(Msg::UnlockCancel);
        let _ = g.update(Msg::Unlocked(true, down()));
        assert!(!g.unlock_retry);
    }
}
