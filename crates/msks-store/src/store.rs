//! SQLite store (original: `msks.model`). The table and column names follow
//! the original's schema so the API rows read the same. Calls are blocking;
//! the daemon runs them through `spawn_blocking`.

use base64::Engine;
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::{Arc, Mutex};

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("{0}")]
    Db(#[from] rusqlite::Error),
    /// A unique constraint refused the write (original: `IntegrityError`).
    #[error("workspace exists")]
    Conflict,
    /// A name that more than one owner holds.
    #[error("workspace name {0:?} is held by more than one owner: {1:?}")]
    Ambiguous(String, Vec<u32>),
    #[error("{0}")]
    Invalid(String),
}

pub type Result<T, E = StoreError> = std::result::Result<T, E>;

/// Who is asking: the owner filter of the original (#1082).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Viewer {
    /// The daemon's own unfiltered read.
    Daemon,
    /// A peer uid; root and the daemon's uid see every row.
    Uid(u32),
    /// An explicit `?owner=` scope: filters even for root.
    Scope(u32),
}

pub fn daemon_uid() -> u32 {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc_geteuid() }
}

unsafe extern "C" {
    #[link_name = "geteuid"]
    fn libc_geteuid() -> u32;
}

impl Viewer {
    pub fn sees_all(self) -> bool {
        match self {
            Viewer::Daemon => true,
            Viewer::Uid(u) => u == 0 || u == daemon_uid(),
            Viewer::Scope(_) => false,
        }
    }
    pub(crate) fn uid(self) -> u32 {
        match self {
            Viewer::Daemon => daemon_uid(),
            Viewer::Uid(u) | Viewer::Scope(u) => u,
        }
    }
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS tokens (
    id INTEGER PRIMARY KEY,
    name VARCHAR NOT NULL,
    token_hash VARCHAR NOT NULL,
    created_at DATETIME NOT NULL,
    revoked BOOLEAN NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS ix_tokens_token_hash ON tokens (token_hash);
CREATE TABLE IF NOT EXISTS workspaces (
    owner_uid INTEGER NOT NULL,
    id VARCHAR NOT NULL PRIMARY KEY,
    name VARCHAR,
    kernel VARCHAR NOT NULL,
    initrd VARCHAR,
    rootfs VARCHAR NOT NULL,
    cmdline TEXT NOT NULL,
    cpus INTEGER NOT NULL,
    mem_mib INTEGER NOT NULL,
    image_hash VARCHAR,
    host VARCHAR,
    root_mib INTEGER NOT NULL DEFAULT 20480,
    home_mib INTEGER NOT NULL DEFAULT 20480,
    egress BOOLEAN NOT NULL DEFAULT 1,
    user_data TEXT,
    ssh_pubkey TEXT,
    login_user VARCHAR,
    egress_slice INTEGER,
    egress_mode VARCHAR NOT NULL DEFAULT 'allow',
    secret_coverage VARCHAR NOT NULL DEFAULT 'all',
    egress_allowlist TEXT,
    mounts TEXT,
    attached_mounts TEXT,
    booted_sizes TEXT,
    timezone VARCHAR,
    disk_epoch INTEGER NOT NULL DEFAULT 0,
    seed_epoch INTEGER NOT NULL DEFAULT 0,
    status VARCHAR NOT NULL,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL,
    CONSTRAINT uq_workspaces_owner_name UNIQUE (owner_uid, name)
);
CREATE TABLE IF NOT EXISTS workspace_proxies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    workspace_id VARCHAR NOT NULL,
    direction VARCHAR NOT NULL,
    listen_host TEXT,
    listen_port INTEGER NOT NULL,
    target_host TEXT,
    target_port INTEGER NOT NULL,
    label TEXT,
    created_at DATETIME NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_workspace_proxies_workspace_id ON workspace_proxies (workspace_id);
CREATE TABLE IF NOT EXISTS egress_consent (
    id VARCHAR NOT NULL PRIMARY KEY,
    workspace_id VARCHAR NOT NULL,
    dest_host VARCHAR NOT NULL,
    dest_port INTEGER NOT NULL,
    decision VARCHAR NOT NULL,
    duration VARCHAR,
    requested_at FLOAT NOT NULL,
    decided_at FLOAT,
    decided_by VARCHAR,
    revoked_at FLOAT,
    revoked_by VARCHAR,
    hmac VARCHAR
);
CREATE INDEX IF NOT EXISTS ix_egress_consent_workspace_id ON egress_consent (workspace_id);
CREATE UNIQUE INDEX IF NOT EXISTS uq_egress_consent_pending ON egress_consent (workspace_id, dest_host, dest_port) WHERE decision = 'pending';
CREATE UNIQUE INDEX IF NOT EXISTS uq_egress_consent_static_denied ON egress_consent (workspace_id, dest_host, dest_port) WHERE decision = 'denied' AND decided_by IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_egress_consent_static_allowed ON egress_consent (workspace_id, dest_host, dest_port) WHERE decision = 'allowed' AND decided_by IS NULL;
CREATE TABLE IF NOT EXISTS placeholders (
    id INTEGER NOT NULL PRIMARY KEY,
    workspaces TEXT NOT NULL,
    name VARCHAR NOT NULL,
    sentinel VARCHAR NOT NULL,
    dests TEXT NOT NULL,
    backend_ref VARCHAR NOT NULL,
    created_at DATETIME NOT NULL,
    expires_at DATETIME,
    owner_uid INTEGER NOT NULL,
    CONSTRAINT uq_placeholders_owner_name UNIQUE (owner_uid, name, workspaces)
);
CREATE UNIQUE INDEX IF NOT EXISTS ix_placeholders_sentinel ON placeholders (sentinel);
CREATE UNIQUE INDEX IF NOT EXISTS ix_placeholders_backend_ref ON placeholders (backend_ref);
CREATE TABLE IF NOT EXISTS secret_audit (
    id INTEGER NOT NULL PRIMARY KEY,
    kind VARCHAR NOT NULL,
    workspaces TEXT NOT NULL,
    name VARCHAR NOT NULL,
    dests TEXT NOT NULL,
    created_at DATETIME NOT NULL,
    owner_uid INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS secret_blobs (
    id INTEGER NOT NULL PRIMARY KEY,
    placeholder_id INTEGER NOT NULL,
    recipient VARCHAR NOT NULL,
    key_hash VARCHAR NOT NULL,
    ciphertext BLOB NOT NULL,
    created_at DATETIME NOT NULL,
    CONSTRAINT uq_secret_blobs_placeholder UNIQUE (placeholder_id, recipient)
);
CREATE INDEX IF NOT EXISTS ix_secret_blobs_placeholder_id ON secret_blobs (placeholder_id);
CREATE TABLE IF NOT EXISTS alembic_version (
    version_num VARCHAR(32) NOT NULL PRIMARY KEY
);
INSERT OR IGNORE INTO alembic_version (version_num)
    SELECT '0025' WHERE NOT EXISTS (SELECT 1 FROM alembic_version);
";

/// A proxy row to insert or rewrite.
pub struct ProxyIn {
    pub workspace_id: String,
    pub direction: String,
    pub listen_host: Option<String>,
    pub listen_port: u16,
    pub target_host: Option<String>,
    pub target_port: u16,
    pub label: Option<String>,
}

const PROXY_SELECT: &str = "SELECT id, workspace_id, direction, listen_host, listen_port, \
    target_host, target_port, label, created_at FROM workspace_proxies";

fn proxy_row(r: &Row) -> rusqlite::Result<Value> {
    let created: String = r.get(8)?;
    Ok(json!({
        "id": r.get::<_, i64>(0)?,
        "workspace_id": r.get::<_, String>(1)?,
        "direction": r.get::<_, String>(2)?,
        "listen_host": r.get::<_, Option<String>>(3)?,
        "listen_port": r.get::<_, i64>(4)?,
        "target_host": r.get::<_, Option<String>>(5)?,
        "target_port": r.get::<_, i64>(6)?,
        "label": r.get::<_, Option<String>>(7)?,
        "created_at": iso(&created),
    }))
}

fn proxy_by_id(db: &Connection, id: i64) -> rusqlite::Result<Option<Value>> {
    db.query_row(&format!("{PROXY_SELECT} WHERE id = ?1"), [id], proxy_row)
        .optional()
}

/// SQLAlchemy's naive-UTC `DateTime` text form.
pub fn now_text() -> String {
    chrono::Utc::now()
        .format("%Y-%m-%d %H:%M:%S%.6f")
        .to_string()
}

/// The `isoformat()` of a stored timestamp (Python drops a zero fraction).
pub fn iso(stored: &str) -> String {
    let t = stored.replacen(' ', "T", 1);
    match t.strip_suffix(".000000") {
        Some(s) => s.to_string(),
        None => t,
    }
}

pub fn hash_token(plaintext: &str) -> String {
    hex::encode(Sha256::digest(plaintext.as_bytes()))
}

/// A fresh token: 32 random bytes, urlsafe base64 without padding.
pub fn new_token() -> String {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).expect("system RNG");
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

/// One fresh instance id: 10 hex digits (5 random bytes).
pub fn new_workspace_id() -> String {
    let mut b = [0u8; 5];
    getrandom::fill(&mut b).expect("system RNG");
    hex::encode(b)
}

#[derive(Clone)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
    pub(crate) audit_key: Arc<Mutex<Option<Vec<u8>>>>,
}

/// Fields of a new workspace row (original: `workspace_fields`).
#[derive(Debug, Clone, Default)]
pub struct NewWorkspace {
    pub id: String,
    pub owner_uid: u32,
    pub name: Option<String>,
    pub kernel: String,
    pub initrd: Option<String>,
    pub rootfs: String,
    pub cmdline: String,
    pub cpus: u32,
    pub mem_mib: u64,
    pub image_hash: Option<String>,
    pub host: Option<String>,
    pub root_mib: u64,
    pub home_mib: u64,
    pub egress: bool,
    pub egress_mode: String,
    pub secret_coverage: String,
    pub egress_allowlist: Vec<String>,
    pub user_data: Option<String>,
    pub ssh_pubkey: Option<String>,
    pub login_user: Option<String>,
    pub timezone: Option<String>,
    pub mounts: Option<Value>,
}

/// A workspace row; `to_json` is the API dict of the original.
#[derive(Debug, Clone, Serialize)]
pub struct Workspace {
    pub id: String,
    pub owner_uid: u32,
    pub name: Option<String>,
    pub kernel: String,
    pub initrd: Option<String>,
    pub rootfs: String,
    pub cmdline: String,
    pub cpus: u32,
    pub mem_mib: u64,
    pub image_hash: Option<String>,
    pub host: Option<String>,
    pub root_mib: u64,
    pub home_mib: u64,
    pub egress: bool,
    pub egress_slice: Option<u32>,
    pub egress_mode: String,
    pub secret_coverage: String,
    pub egress_allowlist: Vec<String>,
    pub mounts: Value,
    pub mounts_pending: bool,
    pub sizes_pending: bool,
    pub user_data: Option<String>,
    pub ssh_pubkey: Option<String>,
    pub login_user: Option<String>,
    pub timezone: Option<String>,
    pub status: String,
    pub seed_epoch: u64,
    pub created_at: String,
}

const WS_COLS: &str = "id, owner_uid, name, kernel, initrd, rootfs, cmdline, cpus, mem_mib, image_hash, host, \
    root_mib, home_mib, egress, egress_slice, egress_mode, secret_coverage, egress_allowlist, mounts, \
    attached_mounts, booted_sizes, user_data, ssh_pubkey, login_user, timezone, status, seed_epoch, created_at";

fn parse_json_list(text: Option<String>) -> Vec<String> {
    text.and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

fn parse_mounts(text: &Option<String>) -> Vec<Value> {
    text.as_deref()
        .and_then(|t| serde_json::from_str::<Vec<Value>>(t).ok())
        .unwrap_or_default()
}

fn workspace_from_row(r: &Row) -> rusqlite::Result<Workspace> {
    let mounts_raw: Option<String> = r.get("mounts")?;
    let attached_raw: Option<String> = r.get("attached_mounts")?;
    let booted: Option<String> = r.get("booted_sizes")?;
    let cpus: u32 = r.get("cpus")?;
    let mem_mib: u64 = r.get("mem_mib")?;
    let root_mib: u64 = r.get("root_mib")?;
    let desired = json!({"cpus": cpus, "mem_mib": mem_mib, "root_mib": root_mib});
    let booted_v = booted
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .filter(Value::is_object)
        .map(|v| json!({"cpus": v["cpus"], "mem_mib": v["mem_mib"], "root_mib": v["root_mib"]}));
    let configured = parse_mounts(&mounts_raw);
    let attached = parse_mounts(&attached_raw);
    let same = |a: &[Value], b: &[Value]| {
        a.iter().all(|x| b.contains(x)) && b.iter().all(|x| a.contains(x))
    };
    let created: String = r.get("created_at")?;
    Ok(Workspace {
        id: r.get("id")?,
        owner_uid: r.get("owner_uid")?,
        name: r.get("name")?,
        kernel: r.get("kernel")?,
        initrd: r.get("initrd")?,
        rootfs: r.get("rootfs")?,
        cmdline: r.get("cmdline")?,
        cpus,
        mem_mib,
        image_hash: r.get("image_hash")?,
        host: r.get("host")?,
        root_mib,
        home_mib: r.get("home_mib")?,
        egress: r.get("egress")?,
        egress_slice: r.get("egress_slice")?,
        egress_mode: r
            .get::<_, Option<String>>("egress_mode")?
            .filter(|m| !m.is_empty())
            .unwrap_or_else(|| "allow".into()),
        secret_coverage: r
            .get::<_, Option<String>>("secret_coverage")?
            .filter(|m| !m.is_empty())
            .unwrap_or_else(|| "all".into()),
        egress_allowlist: parse_json_list(r.get("egress_allowlist")?),
        mounts_pending: !same(&configured, &attached),
        mounts: Value::Array(configured),
        sizes_pending: Some(&desired) != booted_v.as_ref(),
        user_data: r.get("user_data")?,
        ssh_pubkey: r.get("ssh_pubkey")?,
        login_user: r.get("login_user")?,
        timezone: r.get("timezone")?,
        status: r.get("status")?,
        seed_epoch: r.get("seed_epoch")?,
        created_at: iso(&created),
    })
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| StoreError::Invalid(e.to_string()))?;
        }
        Self::from_conn(Connection::open(path)?)
    }

    pub fn open_in_memory() -> Result<Self> {
        Self::from_conn(Connection::open_in_memory()?)
    }

    fn from_conn(conn: Connection) -> Result<Self> {
        conn.pragma_update(None, "journal_mode", "WAL").ok();
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.execute_batch(SCHEMA)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            audit_key: Arc::new(Mutex::new(None)),
        })
    }

    pub(crate) fn db(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|p| p.into_inner())
    }

    // ---- tokens ----

    /// Insert a token; returns `(id, plaintext)`.
    pub fn create_token(&self, name: &str, plaintext: Option<&str>) -> Result<(i64, String)> {
        let token = match plaintext {
            Some(p) => msks_core::settings::validate_token_plaintext(p)
                .map_err(StoreError::Invalid)?
                .to_string(),
            None => new_token(),
        };
        let db = self.db();
        db.execute(
            "INSERT INTO tokens (name, token_hash, created_at, revoked) VALUES (?1, ?2, ?3, 0)",
            params![name, hash_token(&token), now_text()],
        )?;
        Ok((db.last_insert_rowid(), token))
    }

    pub fn list_tokens(&self) -> Result<Vec<Value>> {
        let db = self.db();
        let mut st = db.prepare("SELECT id, name, created_at, revoked FROM tokens ORDER BY id")?;
        let rows = st.query_map([], |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "name": r.get::<_, String>(1)?,
                "created_at": iso(&r.get::<_, String>(2)?),
                "revoked": r.get::<_, bool>(3)?,
            }))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn token_valid(&self, plaintext: &str) -> Result<bool> {
        let revoked: Option<bool> = self
            .db()
            .query_row(
                "SELECT revoked FROM tokens WHERE token_hash = ?1",
                [hash_token(plaintext)],
                |r| r.get(0),
            )
            .optional()?;
        Ok(revoked == Some(false))
    }

    pub fn revoke_token(&self, id: i64) -> Result<bool> {
        Ok(self
            .db()
            .execute("UPDATE tokens SET revoked = 1 WHERE id = ?1", [id])?
            > 0)
    }

    /// Insert the configured bootstrap token when absent (any state counts as present).
    pub fn bootstrap_token(&self, plaintext: &str) -> Result<bool> {
        let exists: bool = self.db().query_row(
            "SELECT EXISTS(SELECT 1 FROM tokens WHERE token_hash = ?1)",
            [hash_token(plaintext)],
            |r| r.get(0),
        )?;
        if exists {
            return Ok(false);
        }
        self.create_token("bootstrap", Some(plaintext))?;
        Ok(true)
    }

    // ---- workspaces ----

    pub fn create_workspace(&self, w: &NewWorkspace) -> Result<Workspace> {
        let now = now_text();
        let allow = if w.egress_allowlist.is_empty() {
            None
        } else {
            Some(serde_json::to_string(&w.egress_allowlist).unwrap())
        };
        let mounts = w
            .mounts
            .as_ref()
            .filter(|m| m.as_array().is_some_and(|a| !a.is_empty()))
            .map(|m| m.to_string());
        let res = self.db().execute(
            "INSERT INTO workspaces (owner_uid, id, name, kernel, initrd, rootfs, cmdline, cpus, mem_mib, \
             image_hash, host, root_mib, home_mib, egress, user_data, ssh_pubkey, login_user, egress_mode, \
             secret_coverage, egress_allowlist, mounts, timezone, disk_epoch, seed_epoch, status, created_at, updated_at) \
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,0,0,'created',?23,?23)",
            params![
                w.owner_uid, w.id, w.name, w.kernel, w.initrd, w.rootfs, w.cmdline, w.cpus, w.mem_mib,
                w.image_hash, w.host, w.root_mib, w.home_mib, w.egress, w.user_data, w.ssh_pubkey, w.login_user,
                w.egress_mode, w.secret_coverage, allow, mounts, w.timezone, now
            ],
        );
        match res {
            Ok(_) => {}
            Err(rusqlite::Error::SqliteFailure(e, _))
                if e.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                return Err(StoreError::Conflict);
            }
            Err(e) => return Err(e.into()),
        }
        self.get_exact(&w.id)?
            .ok_or_else(|| StoreError::Invalid("row vanished".into()))
    }

    fn get_exact(&self, id: &str) -> Result<Option<Workspace>> {
        let sql = format!("SELECT {WS_COLS} FROM workspaces WHERE id = ?1");
        Ok(self
            .db()
            .query_row(&sql, [id], workspace_from_row)
            .optional()?)
    }

    /// One row by id-or-name reference under the viewer's filter.
    /// A foreign row answers `None`, the same as an absent one.
    pub fn resolve(&self, reference: &str, viewer: Viewer) -> Result<Option<Workspace>> {
        if let Some(row) = self.get_exact(reference)? {
            return Ok((viewer.sees_all() || row.owner_uid == viewer.uid()).then_some(row));
        }
        let sql = format!("SELECT {WS_COLS} FROM workspaces WHERE name = ?1");
        let rows: Vec<Workspace> = {
            let db = self.db();
            let mut st = db.prepare(&sql)?;
            st.query_map([reference], workspace_from_row)?
                .collect::<rusqlite::Result<_>>()?
        };
        let rows: Vec<Workspace> = rows
            .into_iter()
            .filter(|r| viewer.sees_all() || r.owner_uid == viewer.uid())
            .collect();
        if rows.len() > 1 {
            let mut owners: Vec<u32> = rows.iter().map(|r| r.owner_uid).collect();
            owners.sort_unstable();
            owners.dedup();
            return Err(StoreError::Ambiguous(reference.to_string(), owners));
        }
        Ok(rows.into_iter().next())
    }

    pub fn list_workspaces(&self, viewer: Viewer) -> Result<Vec<Workspace>> {
        let sql = format!("SELECT {WS_COLS} FROM workspaces ORDER BY created_at, id");
        let db = self.db();
        let mut st = db.prepare(&sql)?;
        let rows: Vec<Workspace> = st
            .query_map([], workspace_from_row)?
            .collect::<rusqlite::Result<_>>()?;
        Ok(rows
            .into_iter()
            .filter(|r| viewer.sees_all() || r.owner_uid == viewer.uid())
            .collect())
    }

    /// Whether a new workspace named `name` for `caller` must be refused:
    /// the name equals a live id, or the caller already holds it.
    pub fn create_ref_blocked(&self, name: &str, caller: u32) -> Result<bool> {
        Ok(self.db().query_row(
            "SELECT EXISTS(SELECT 1 FROM workspaces WHERE id = ?1 OR (owner_uid = ?2 AND name = ?1))",
            params![name, caller],
            |r| r.get(0),
        )?)
    }

    pub fn id_taken(&self, id: &str) -> Result<bool> {
        Ok(self.db().query_row(
            "SELECT EXISTS(SELECT 1 FROM workspaces WHERE id = ?1 OR name = ?1)",
            [id],
            |r| r.get(0),
        )?)
    }

    /// A fresh id that no id or name holds.
    pub fn mint_workspace_id(&self) -> Result<String> {
        loop {
            let c = new_workspace_id();
            if !self.id_taken(&c)? {
                return Ok(c);
            }
        }
    }

    pub fn rename_workspace(&self, id: &str, name: &str) -> Result<bool> {
        let n = self.db().execute(
            "UPDATE workspaces SET name = ?1, updated_at = ?2 WHERE id = ?3",
            params![name, now_text(), id],
        );
        match n {
            Ok(n) => Ok(n > 0),
            Err(rusqlite::Error::SqliteFailure(e, _))
                if e.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                Err(StoreError::Conflict)
            }
            Err(e) => Err(e.into()),
        }
    }

    pub fn set_status(&self, id: &str, status: &str) -> Result<()> {
        self.db().execute(
            "UPDATE workspaces SET status = ?1, updated_at = ?2 WHERE id = ?3",
            params![status, now_text(), id],
        )?;
        Ok(())
    }

    /// Set the egress mode, and the allow list when one is given. `false`
    /// when the workspace is gone.
    pub fn set_egress_policy(
        &self,
        id: &str,
        mode: &str,
        allowlist: Option<&[String]>,
    ) -> Result<bool> {
        let db = self.db();
        let n = match allowlist {
            None => db.execute(
                "UPDATE workspaces SET egress_mode = ?1, updated_at = ?2 WHERE id = ?3",
                params![mode, now_text(), id],
            )?,
            Some(list) => {
                let text = if list.is_empty() {
                    None
                } else {
                    Some(serde_json::to_string(list).unwrap())
                };
                db.execute(
                    "UPDATE workspaces SET egress_mode = ?1, egress_allowlist = ?2, updated_at = ?3 WHERE id = ?4",
                    params![mode, text, now_text(), id],
                )?
            }
        };
        Ok(n > 0)
    }

    /// Disk sizes (either may stay as it is).
    pub fn set_sizes(&self, id: &str, root_mib: Option<u64>, home_mib: Option<u64>) -> Result<()> {
        self.db().execute(
            "UPDATE workspaces SET root_mib = COALESCE(?1, root_mib), home_mib = COALESCE(?2, home_mib), \
             updated_at = ?3 WHERE id = ?4",
            params![root_mib, home_mib, now_text(), id],
        )?;
        Ok(())
    }

    /// Topology the next boot reads (either may stay as it is).
    pub fn set_topology(&self, id: &str, cpus: Option<u32>, mem_mib: Option<u64>) -> Result<()> {
        self.db().execute(
            "UPDATE workspaces SET cpus = COALESCE(?1, cpus), mem_mib = COALESCE(?2, mem_mib), \
             updated_at = ?3 WHERE id = ?4",
            params![cpus, mem_mib, now_text(), id],
        )?;
        Ok(())
    }

    pub fn set_booted_sizes(&self, id: &str, cpus: u32, mem_mib: u64, root_mib: u64) -> Result<()> {
        let v = json!({"cpus": cpus, "mem_mib": mem_mib, "root_mib": root_mib}).to_string();
        self.db().execute(
            "UPDATE workspaces SET booted_sizes = ?1 WHERE id = ?2",
            params![v, id],
        )?;
        Ok(())
    }

    pub fn set_mounts(&self, id: &str, mounts: &Value) -> Result<()> {
        let text = mounts
            .as_array()
            .filter(|a| !a.is_empty())
            .map(|_| mounts.to_string());
        self.db().execute(
            "UPDATE workspaces SET mounts = ?1 WHERE id = ?2",
            params![text, id],
        )?;
        Ok(())
    }

    /// One bump per seed bake or renewal, so a returning mount set gets a
    /// fresh instance id.
    pub fn bump_seed_epoch(&self, id: &str) -> Result<()> {
        self.db().execute(
            "UPDATE workspaces SET seed_epoch = seed_epoch + 1 WHERE id = ?1",
            [id],
        )?;
        Ok(())
    }

    pub fn set_attached_mounts(&self, id: &str, mounts: &Value) -> Result<()> {
        self.db().execute(
            "UPDATE workspaces SET attached_mounts = ?1 WHERE id = ?2",
            params![mounts.to_string(), id],
        )?;
        Ok(())
    }

    pub fn delete_workspace(&self, id: &str) -> Result<bool> {
        let db = self.db();
        db.execute(
            "DELETE FROM workspace_proxies WHERE workspace_id = ?1",
            [id],
        )?;
        db.execute("DELETE FROM egress_consent WHERE workspace_id = ?1", [id])?;
        Ok(db.execute("DELETE FROM workspaces WHERE id = ?1", [id])? > 0)
    }

    pub fn create_proxy(&self, p: &ProxyIn) -> Result<Value> {
        let db = self.db();
        db.execute(
            "INSERT INTO workspace_proxies (workspace_id, direction, listen_host, listen_port, \
             target_host, target_port, label, created_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            params![
                p.workspace_id,
                p.direction,
                p.listen_host,
                p.listen_port,
                p.target_host,
                p.target_port,
                p.label,
                now_text()
            ],
        )?;
        let id = db.last_insert_rowid();
        Ok(proxy_by_id(&db, id)?.unwrap_or(Value::Null))
    }

    /// Every proxy row (all workspaces), or one workspace's, by id.
    pub fn list_proxies(&self, workspace: Option<&str>) -> Result<Vec<Value>> {
        let db = self.db();
        let mut st = db.prepare(&format!(
            "{PROXY_SELECT} WHERE (?1 IS NULL OR workspace_id = ?1) ORDER BY id"
        ))?;
        Ok(st
            .query_map([workspace], proxy_row)?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub fn get_proxy(&self, workspace: &str, id: i64) -> Result<Option<Value>> {
        Ok(proxy_by_id(&self.db(), id)?.filter(|v| v["workspace_id"] == workspace))
    }

    pub fn update_proxy(&self, id: i64, p: &ProxyIn) -> Result<Option<Value>> {
        let db = self.db();
        let n = db.execute(
            "UPDATE workspace_proxies SET direction=?1, listen_host=?2, listen_port=?3, \
             target_host=?4, target_port=?5, label=?6 WHERE id=?7 AND workspace_id=?8",
            params![
                p.direction,
                p.listen_host,
                p.listen_port,
                p.target_host,
                p.target_port,
                p.label,
                id,
                p.workspace_id
            ],
        )?;
        if n == 0 {
            return Ok(None);
        }
        Ok(proxy_by_id(&db, id)?)
    }

    pub fn delete_proxy(&self, workspace: &str, id: i64) -> Result<bool> {
        Ok(self.db().execute(
            "DELETE FROM workspace_proxies WHERE id=?1 AND workspace_id=?2",
            params![id, workspace],
        )? > 0)
    }

    /// Rows currently marked running (for the daemon's restart reconciliation).
    pub fn ids_with_status(&self, status: &str) -> Result<Vec<String>> {
        let db = self.db();
        let mut st = db.prepare("SELECT id FROM workspaces WHERE status = ?1")?;
        Ok(st
            .query_map([status], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nw(id: &str, owner: u32, name: Option<&str>) -> NewWorkspace {
        NewWorkspace {
            id: id.into(),
            owner_uid: owner,
            name: name.map(String::from),
            kernel: "/k".into(),
            rootfs: "/r".into(),
            cmdline: "c".into(),
            cpus: 2,
            mem_mib: 512,
            root_mib: 1024,
            home_mib: 2048,
            egress: true,
            egress_mode: "allow".into(),
            secret_coverage: "all".into(),
            ..Default::default()
        }
    }

    #[test]
    fn tokens_hash_validate_and_revoke() {
        let s = Store::open_in_memory().unwrap();
        let (id, tok) = s.create_token("t", None).unwrap();
        assert!(s.token_valid(&tok).unwrap());
        assert!(!s.token_valid("nope").unwrap());
        assert!(s.revoke_token(id).unwrap());
        assert!(!s.token_valid(&tok).unwrap());
        assert!(!s.revoke_token(999).unwrap());
        let listed = s.list_tokens().unwrap();
        assert_eq!(listed[0]["revoked"], true);
        assert!(listed[0].get("token_hash").is_none());
        assert!(s.create_token("bad", Some("has space")).is_err());
    }

    #[test]
    fn bootstrap_is_idempotent_even_when_revoked() {
        let s = Store::open_in_memory().unwrap();
        assert!(s.bootstrap_token("boot").unwrap());
        assert!(!s.bootstrap_token("boot").unwrap());
        s.revoke_token(1).unwrap();
        assert!(!s.bootstrap_token("boot").unwrap());
        assert!(!s.token_valid("boot").unwrap());
    }

    #[test]
    fn token_shape() {
        let t = new_token();
        assert_eq!(t.len(), 43);
        assert!(msks_core::settings::validate_token_plaintext(&t).is_ok());
        assert_eq!(new_workspace_id().len(), 10);
    }

    #[test]
    fn workspace_roundtrip_matches_api_dict() {
        let s = Store::open_in_memory().unwrap();
        let w = s
            .create_workspace(&nw("aaaaaaaaaa", 5000, Some("dev")))
            .unwrap();
        let v = serde_json::to_value(&w).unwrap();
        assert_eq!(v["status"], "created");
        assert_eq!(v["egress_allowlist"], json!([]));
        assert_eq!(v["mounts"], json!([]));
        assert_eq!(v["mounts_pending"], false);
        assert_eq!(v["sizes_pending"], true);
        assert!(v["created_at"].as_str().unwrap().contains('T'));
        s.set_booted_sizes("aaaaaaaaaa", 2, 512, 1024).unwrap();
        assert_eq!(
            serde_json::to_value(s.resolve("dev", Viewer::Daemon).unwrap().unwrap()).unwrap()["sizes_pending"],
            false
        );
    }

    #[test]
    fn name_is_unique_per_owner_and_ref_blocking() {
        let s = Store::open_in_memory().unwrap();
        s.create_workspace(&nw("aaaaaaaaaa", 5000, Some("dev")))
            .unwrap();
        assert!(matches!(
            s.create_workspace(&nw("bbbbbbbbbb", 5000, Some("dev"))),
            Err(StoreError::Conflict)
        ));
        s.create_workspace(&nw("cccccccccc", 5001, Some("dev")))
            .unwrap();
        assert!(s.create_ref_blocked("dev", 5000).unwrap());
        assert!(
            s.create_ref_blocked("aaaaaaaaaa", 1005).unwrap(),
            "an id blocks the same name for anyone"
        );
        assert!(!s.create_ref_blocked("other", 5000).unwrap());
    }

    #[test]
    fn owner_filter_masks_foreign_rows_and_flags_ambiguity() {
        let s = Store::open_in_memory().unwrap();
        s.create_workspace(&nw("aaaaaaaaaa", 5000, Some("dev")))
            .unwrap();
        s.create_workspace(&nw("cccccccccc", 5001, Some("dev")))
            .unwrap();
        assert!(
            s.resolve("aaaaaaaaaa", Viewer::Uid(5001))
                .unwrap()
                .is_none()
        );
        assert_eq!(
            s.resolve("dev", Viewer::Uid(5001)).unwrap().unwrap().id,
            "cccccccccc"
        );
        assert!(matches!(
            s.resolve("dev", Viewer::Uid(0)),
            Err(StoreError::Ambiguous(..))
        ));
        assert_eq!(
            s.resolve("dev", Viewer::Scope(5000)).unwrap().unwrap().id,
            "aaaaaaaaaa"
        );
        assert_eq!(s.list_workspaces(Viewer::Uid(5000)).unwrap().len(), 1);
        assert_eq!(s.list_workspaces(Viewer::Uid(0)).unwrap().len(), 2);
    }

    #[test]
    fn status_and_delete() {
        let s = Store::open_in_memory().unwrap();
        s.create_workspace(&nw("aaaaaaaaaa", 1, None)).unwrap();
        s.set_status("aaaaaaaaaa", "running").unwrap();
        assert_eq!(s.ids_with_status("running").unwrap(), vec!["aaaaaaaaaa"]);
        assert!(s.delete_workspace("aaaaaaaaaa").unwrap());
        assert!(s.resolve("aaaaaaaaaa", Viewer::Daemon).unwrap().is_none());
    }

    #[test]
    fn timestamps_use_python_isoformat() {
        assert_eq!(iso("2026-01-02 03:04:05.000000"), "2026-01-02T03:04:05");
        assert_eq!(
            iso("2026-01-02 03:04:05.123456"),
            "2026-01-02T03:04:05.123456"
        );
    }
}
