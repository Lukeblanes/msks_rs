//! Placeholder rows, their age blobs and the secret audit trail.
//! Ported from the original `model/secret_ops.py` (© Chris McDonough, MIT).

use crate::store::{Result, Store, StoreError, Viewer, daemon_uid, iso, now_text};
use rusqlite::{OptionalExtension, Row, params};
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub const AUDIT_KINDS: [&str; 4] = ["mint", "revoke", "expiry", "unlock"];

pub const SENTINEL_PREFIX: &str = "mskssec1_";
pub const OWNER_WIDE_SENTINEL_PREFIX: &str = "mskssec2_";

/// A fresh placeholder sentinel: `mskssec2_` for the owner-wide row,
/// `mskssec1_` for a scoped one, plus 32 random bytes base64url.
pub fn new_sentinel(owner_wide: bool) -> String {
    use base64::Engine;
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).expect("os randomness");
    let prefix = if owner_wide {
        OWNER_WIDE_SENTINEL_PREFIX
    } else {
        SENTINEL_PREFIX
    };
    format!(
        "{prefix}{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
    )
}

/// The backend ref of a placeholder: `MSKSWS_<owner>_<ws...>_<name>` scoped,
/// `MSKSDAEMON_<owner>_<name>` owner-wide; non `[A-Za-z0-9_]` become `_`.
pub fn backend_ref(owner_uid: u32, workspaces: &[String], name: &str) -> String {
    let mut ws: Vec<&String> = workspaces.iter().collect();
    ws.sort();
    ws.dedup();
    let mut parts = vec![owner_uid.to_string()];
    parts.extend(ws.iter().map(|w| w.to_string()));
    parts.push(name.to_string());
    let prefix = if workspaces.is_empty() {
        "MSKSDAEMON_"
    } else {
        "MSKSWS_"
    };
    let body: Vec<String> = parts
        .iter()
        .map(|p| {
            p.chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '_' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect::<String>()
                .to_uppercase()
        })
        .collect();
    format!("{prefix}{}", body.join("_"))
}

/// `^[A-Za-z_][A-Za-z0-9_]*$`
pub fn valid_name(name: &str) -> bool {
    let mut c = name.chars();
    matches!(c.next(), Some(f) if f.is_ascii_alphabetic() || f == '_')
        && c.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// A destination entry: an exact hostname or a label-anchored `.suffix`.
pub fn valid_dest(d: &str) -> bool {
    let d = d.strip_prefix('.').unwrap_or(d);
    !d.is_empty()
        && d.split('.').all(|l| {
            let b = l.as_bytes();
            !b.is_empty()
                && b[0] != b'-'
                && b[b.len() - 1] != b'-'
                && b.iter()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        })
}

/// Canonical stored form of a coverage set: sorted, de-duplicated JSON.
pub fn coverage_key(workspaces: &[String]) -> String {
    let mut v: Vec<&String> = workspaces.iter().collect();
    v.sort();
    v.dedup();
    serde_json::to_string(&v).unwrap_or_else(|_| "[]".into())
}

fn parse_list(s: &str) -> Value {
    serde_json::from_str(s).unwrap_or_else(|_| json!([]))
}

const PH_COLS: &str =
    "id, owner_uid, workspaces, name, sentinel, dests, backend_ref, created_at, expires_at";

fn ph_row(r: &Row) -> rusqlite::Result<Value> {
    let created: String = r.get(7)?;
    let expires: Option<String> = r.get(8)?;
    Ok(json!({
        "id": r.get::<_, i64>(0)?,
        "owner_uid": r.get::<_, i64>(1)?,
        "workspaces": parse_list(&r.get::<_, String>(2)?),
        "name": r.get::<_, String>(3)?,
        "sentinel": r.get::<_, String>(4)?,
        "dests": parse_list(&r.get::<_, String>(5)?),
        "backend_ref": r.get::<_, String>(6)?,
        "created_at": iso(&created),
        "expires_at": expires.map(|e| iso(&e)),
    }))
}

fn audit_row(r: &Row) -> rusqlite::Result<Value> {
    let created: String = r.get(6)?;
    Ok(json!({
        "id": r.get::<_, i64>(0)?,
        "kind": r.get::<_, String>(1)?,
        "owner_uid": r.get::<_, i64>(2)?,
        "workspaces": parse_list(&r.get::<_, String>(3)?),
        "name": r.get::<_, String>(4)?,
        "dests": parse_list(&r.get::<_, String>(5)?),
        "created_at": iso(&created),
    }))
}

const AUDIT_COLS: &str = "id, kind, owner_uid, workspaces, name, dests, created_at";

/// A blob row as served to clients.
#[derive(Debug, Clone)]
pub struct Blob {
    pub recipient: String,
    pub key_hash: String,
    pub ciphertext: Vec<u8>,
    pub created_at: String,
}

fn is_unique(e: &rusqlite::Error) -> bool {
    matches!(e, rusqlite::Error::SqliteFailure(f, _)
        if f.code == rusqlite::ErrorCode::ConstraintViolation)
}

/// A placeholder to insert.
pub struct PlaceholderIn<'a> {
    pub owner_uid: Option<u32>,
    pub workspaces: &'a [String],
    pub name: &'a str,
    pub sentinel: &'a str,
    pub dests: &'a [String],
    pub backend_ref: &'a str,
    /// Naive-UTC text as from [`now_text`] shape, or none.
    pub expires_at: Option<String>,
}

impl Store {
    /// Insert a placeholder; `Conflict` on an (owner, coverage, name),
    /// sentinel or backend-ref collision.
    pub fn create_placeholder(&self, p: &PlaceholderIn) -> Result<Value> {
        let db = self.db();
        let r = db.execute(
            "INSERT INTO placeholders (owner_uid, workspaces, name, sentinel, dests, backend_ref, \
             created_at, expires_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            params![
                p.owner_uid.unwrap_or_else(daemon_uid),
                coverage_key(p.workspaces),
                p.name,
                p.sentinel,
                serde_json::to_string(p.dests).unwrap_or_default(),
                p.backend_ref,
                now_text(),
                p.expires_at
            ],
        );
        match r {
            Ok(_) => {}
            Err(e) if is_unique(&e) => return Err(StoreError::Conflict),
            Err(e) => return Err(e.into()),
        }
        let id = db.last_insert_rowid();
        Ok(db.query_row(
            &format!("SELECT {PH_COLS} FROM placeholders WHERE id = ?1"),
            [id],
            ph_row,
        )?)
    }

    /// All placeholder rows in insertion order; a viewer the filter does not
    /// bypass sees only its own mints.
    pub fn list_placeholders(&self, viewer: Viewer) -> Result<Vec<Value>> {
        let db = self.db();
        let all = viewer.sees_all();
        let mut st = db.prepare(&format!(
            "SELECT {PH_COLS} FROM placeholders WHERE (?1 OR owner_uid = ?2) ORDER BY id"
        ))?;
        Ok(st
            .query_map(params![all, viewer.uid()], ph_row)?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub fn get_placeholder(&self, id: i64) -> Result<Option<Value>> {
        Ok(self
            .db()
            .query_row(
                &format!("SELECT {PH_COLS} FROM placeholders WHERE id = ?1"),
                [id],
                ph_row,
            )
            .optional()?)
    }

    /// The placeholder with this exact owner, coverage set and name.
    pub fn placeholder_for(
        &self,
        workspaces: &[String],
        name: &str,
        owner_uid: Option<u32>,
    ) -> Result<Option<Value>> {
        Ok(self
            .db()
            .query_row(
                &format!(
                    "SELECT {PH_COLS} FROM placeholders WHERE owner_uid = ?1 AND workspaces = ?2 AND name = ?3"
                ),
                params![owner_uid.unwrap_or_else(daemon_uid), coverage_key(workspaces), name],
                ph_row,
            )
            .optional()?)
    }

    pub fn placeholder_by_ref(&self, backend_ref: &str) -> Result<Option<Value>> {
        Ok(self
            .db()
            .query_row(
                &format!("SELECT {PH_COLS} FROM placeholders WHERE backend_ref = ?1"),
                [backend_ref],
                ph_row,
            )
            .optional()?)
    }

    pub fn renew_placeholder(&self, id: i64, expires_at: Option<&str>) -> Result<bool> {
        Ok(self.db().execute(
            "UPDATE placeholders SET expires_at = ?1 WHERE id = ?2",
            params![expires_at, id],
        )? > 0)
    }

    /// Remove a placeholder and its blobs in one transaction.
    pub fn delete_placeholder(&self, id: i64) -> Result<bool> {
        let mut db = self.db();
        let tx = db.transaction()?;
        tx.execute("DELETE FROM secret_blobs WHERE placeholder_id = ?1", [id])?;
        let n = tx.execute("DELETE FROM placeholders WHERE id = ?1", [id])?;
        tx.commit()?;
        Ok(n > 0)
    }

    /// The per-request swap gate: a row exists for the sentinel and has not
    /// expired.
    pub fn placeholder_valid(&self, sentinel: &str) -> Result<bool> {
        let exp: Option<Option<String>> = self
            .db()
            .query_row(
                "SELECT expires_at FROM placeholders WHERE sentinel = ?1",
                [sentinel],
                |r| r.get(0),
            )
            .optional()?;
        Ok(match exp {
            None => false,
            Some(None) => true,
            Some(Some(e)) => e > now_text(),
        })
    }

    /// Placeholder rows whose deadline has passed.
    pub fn expired_placeholders(&self) -> Result<Vec<Value>> {
        let db = self.db();
        let mut st = db.prepare(&format!(
            "SELECT {PH_COLS} FROM placeholders WHERE expires_at IS NOT NULL AND expires_at <= ?1 ORDER BY id"
        ))?;
        Ok(st
            .query_map([now_text()], ph_row)?
            .collect::<rusqlite::Result<_>>()?)
    }

    /// Replace one placeholder's blob set atomically: `recipient ->
    /// (key_hash, ciphertext)`.
    pub fn write_secret_blobs(
        &self,
        placeholder_id: i64,
        blobs: &BTreeMap<String, (String, Vec<u8>)>,
    ) -> Result<()> {
        let mut db = self.db();
        let tx = db.transaction()?;
        tx.execute(
            "DELETE FROM secret_blobs WHERE placeholder_id = ?1",
            [placeholder_id],
        )?;
        let now = now_text();
        for (rcpt, (hash, ct)) in blobs {
            tx.execute(
                "INSERT INTO secret_blobs (placeholder_id, recipient, key_hash, ciphertext, created_at) \
                 VALUES (?1,?2,?3,?4,?5)",
                params![placeholder_id, rcpt, hash, ct, now],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn secret_blobs(&self, placeholder_id: i64) -> Result<Vec<Blob>> {
        let db = self.db();
        let mut st = db.prepare(
            "SELECT recipient, key_hash, ciphertext, created_at FROM secret_blobs \
             WHERE placeholder_id = ?1 ORDER BY recipient",
        )?;
        Ok(st
            .query_map([placeholder_id], |r| {
                Ok(Blob {
                    recipient: r.get(0)?,
                    key_hash: r.get(1)?,
                    ciphertext: r.get(2)?,
                    created_at: iso(&r.get::<_, String>(3)?),
                })
            })?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub fn drop_secret_blob(&self, placeholder_id: i64, recipient: &str) -> Result<bool> {
        Ok(self.db().execute(
            "DELETE FROM secret_blobs WHERE placeholder_id = ?1 AND recipient = ?2",
            params![placeholder_id, recipient],
        )? > 0)
    }

    /// `{id: ssh public key line}` of the workspaces a row's blobs belong to:
    /// the explicit coverage when scoped, else every key-carrying workspace
    /// with `all` coverage the owner holds.
    pub fn secret_recipient_keys(
        &self,
        coverage: &[String],
        owner_uid: Option<u32>,
    ) -> Result<BTreeMap<String, String>> {
        let db = self.db();
        let mut out = BTreeMap::new();
        if coverage.is_empty() {
            let mut st = db.prepare(
                "SELECT id, ssh_pubkey FROM workspaces WHERE secret_coverage = 'all' AND owner_uid = ?1",
            )?;
            for r in st.query_map([owner_uid.unwrap_or_else(daemon_uid)], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
            })? {
                let (id, key) = r?;
                if let Some(k) = key.filter(|k| !k.is_empty()) {
                    out.insert(id, k);
                }
            }
        } else {
            let mut st = db.prepare("SELECT ssh_pubkey FROM workspaces WHERE id = ?1")?;
            for id in coverage {
                let key: Option<Option<String>> = st.query_row([id], |r| r.get(0)).optional()?;
                if let Some(k) = key.flatten().filter(|k| !k.is_empty()) {
                    out.insert(id.clone(), k);
                }
            }
        }
        Ok(out)
    }

    /// `{"missing": [...], "stale": [...]}`, or None for an absent row.
    pub fn secret_blob_staleness(&self, placeholder_id: i64) -> Result<Option<Value>> {
        let Some(row) = self.get_placeholder(placeholder_id)? else {
            return Ok(None);
        };
        let cov: Vec<String> = row["workspaces"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        let owner = row["owner_uid"].as_u64().map(|u| u as u32);
        let expected = self.secret_recipient_keys(&cov, owner)?;
        let blobs: BTreeMap<String, String> = self
            .secret_blobs(placeholder_id)?
            .into_iter()
            .map(|b| (b.recipient, b.key_hash))
            .collect();
        let (mut missing, mut stale) = (vec![], vec![]);
        for (id, line) in &expected {
            match blobs.get(id) {
                None => missing.push(id.clone()),
                Some(h) if *h != msks_age_hash(line) => stale.push(id.clone()),
                _ => {}
            }
        }
        Ok(Some(json!({"missing": missing, "stale": stale})))
    }

    pub fn set_secret_coverage(&self, workspace_id: &str, value: &str) -> Result<bool> {
        Ok(self.db().execute(
            "UPDATE workspaces SET secret_coverage = ?1 WHERE id = ?2",
            params![value, workspace_id],
        )? > 0)
    }

    /// Append one lifecycle event for a placeholder row; returns its id.
    pub fn record_audit(&self, kind: &str, row: &Value) -> Result<i64> {
        if !AUDIT_KINDS.contains(&kind) {
            return Err(StoreError::Invalid(format!("unknown audit kind: {kind:?}")));
        }
        let ws: Vec<String> = row["workspaces"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        let db = self.db();
        db.execute(
            "INSERT INTO secret_audit (kind, owner_uid, workspaces, name, dests, created_at) \
             VALUES (?1,?2,?3,?4,?5,?6)",
            params![
                kind,
                row["owner_uid"]
                    .as_i64()
                    .unwrap_or_else(|| daemon_uid() as i64),
                coverage_key(&ws),
                row["name"].as_str().unwrap_or(""),
                row["dests"].to_string(),
                now_text()
            ],
        )?;
        Ok(db.last_insert_rowid())
    }

    /// Newest events first.
    pub fn list_audit(&self, limit: i64, viewer: Viewer) -> Result<Vec<Value>> {
        let db = self.db();
        let mut st = db.prepare(&format!(
            "SELECT {AUDIT_COLS} FROM secret_audit WHERE (?1 OR owner_uid = ?2) ORDER BY id DESC LIMIT ?3"
        ))?;
        Ok(st
            .query_map(params![viewer.sees_all(), viewer.uid(), limit], audit_row)?
            .collect::<rusqlite::Result<_>>()?)
    }

    /// Events whose coverage includes the workspace and whose owner owns it,
    /// oldest first (the newest `limit`).
    pub fn list_workspace_audit(&self, workspace_id: &str, limit: i64) -> Result<Vec<Value>> {
        let Some(ws) = self.resolve(workspace_id, Viewer::Daemon)? else {
            return Ok(vec![]);
        };
        let db = self.db();
        let mut st = db.prepare(&format!(
            "SELECT {AUDIT_COLS} FROM secret_audit WHERE owner_uid = ?1 \
             AND (workspaces = '[]' OR workspaces LIKE ?2) ORDER BY id DESC LIMIT ?3"
        ))?;
        let mut v: Vec<Value> = st
            .query_map(
                params![ws.owner_uid, format!("%\"{}\"%", ws.id), limit],
                audit_row,
            )?
            .collect::<rusqlite::Result<_>>()?;
        v.reverse();
        Ok(v)
    }
}

/// SHA-256 hex of an ssh public key line (same as `msks_age::secret_key_hash`).
fn msks_age_hash(line: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(line.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ph<'a>(ws: &'a [String], name: &'a str, sent: &'a str, r: &'a str) -> PlaceholderIn<'a> {
        PlaceholderIn {
            owner_uid: Some(5000),
            workspaces: ws,
            name,
            sentinel: sent,
            dests: &[],
            backend_ref: r,
            expires_at: None,
        }
    }

    #[test]
    fn placeholder_lifecycle_and_collisions() {
        let s = Store::open_in_memory().unwrap();
        let ws = vec!["bbbbbbbbbb".to_string(), "aaaaaaaaaa".to_string()];
        let row = s
            .create_placeholder(&ph(&ws, "api", "mskssec1_x", "R1"))
            .unwrap();
        assert_eq!(row["workspaces"], json!(["aaaaaaaaaa", "bbbbbbbbbb"]));
        assert!(matches!(
            s.create_placeholder(&ph(&ws, "api", "mskssec1_y", "R2")),
            Err(StoreError::Conflict)
        ));
        assert!(matches!(
            s.create_placeholder(&ph(&[], "other", "mskssec1_x", "R3")),
            Err(StoreError::Conflict)
        ));
        assert!(s.placeholder_valid("mskssec1_x").unwrap());
        assert!(!s.placeholder_valid("nope").unwrap());
        let id = row["id"].as_i64().unwrap();
        s.renew_placeholder(id, Some("2000-01-01 00:00:00.000000"))
            .unwrap();
        assert!(!s.placeholder_valid("mskssec1_x").unwrap());
        assert_eq!(s.expired_placeholders().unwrap().len(), 1);
        assert_eq!(s.list_placeholders(Viewer::Uid(5001)).unwrap().len(), 0);
        assert_eq!(s.list_placeholders(Viewer::Uid(5000)).unwrap().len(), 1);
        assert_eq!(s.list_placeholders(Viewer::Uid(0)).unwrap().len(), 1);
        let mut b = BTreeMap::new();
        b.insert("aaaaaaaaaa".to_string(), ("h".to_string(), vec![1, 2]));
        s.write_secret_blobs(id, &b).unwrap();
        assert_eq!(s.secret_blobs(id).unwrap().len(), 1);
        assert!(s.delete_placeholder(id).unwrap());
        assert!(s.secret_blobs(id).unwrap().is_empty());
    }

    #[test]
    fn helpers() {
        assert!(new_sentinel(false).starts_with("mskssec1_"));
        assert!(new_sentinel(true).starts_with("mskssec2_"));
        assert_eq!(new_sentinel(true).len(), 9 + 43);
        assert_eq!(
            backend_ref(1000, &["ab-c".into(), "aa".into()], "k"),
            "MSKSWS_1000_AA_AB_C_K"
        );
        assert_eq!(backend_ref(0, &[], "api"), "MSKSDAEMON_0_API");
        assert!(valid_name("_a1") && !valid_name("1a") && !valid_name(""));
        assert!(valid_dest("api.example.com") && valid_dest(".example.com"));
        assert!(!valid_dest("-a.com") && !valid_dest("a..com") && !valid_dest("A.com"));
    }

    #[test]
    fn audit_and_alembic_stamp() {
        let s = Store::open_in_memory().unwrap();
        let row = json!({"owner_uid": 5000, "workspaces": ["a"], "name": "n", "dests": ["x.com"]});
        s.record_audit("mint", &row).unwrap();
        assert!(s.record_audit("bogus", &row).is_err());
        assert_eq!(s.list_audit(10, Viewer::Uid(5000)).unwrap().len(), 1);
        assert_eq!(s.list_audit(10, Viewer::Uid(5001)).unwrap().len(), 0);
        let v: String = s
            .db()
            .query_row("SELECT version_num FROM alembic_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, "0025");
    }
}
