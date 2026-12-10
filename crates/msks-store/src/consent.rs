//! The `egress_consent` table: one row per consented destination, with the
//! lifecycle `pending -> allowed | denied | expired | revoked`.
//! Ported from the original `model/egress_consent.py` (© Chris McDonough, MIT).

use crate::store::{Result, Store};
use hmac::{Hmac, Mac};
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde_json::{Value, json};
use sha2::Sha256;

pub const PENDING: &str = "pending";
pub const ALLOWED: &str = "allowed";
pub const DENIED: &str = "denied";
pub const EXPIRED: &str = "expired";
pub const REVOKED: &str = "revoked";
pub const DECISIONS: [&str; 5] = [PENDING, ALLOWED, DENIED, EXPIRED, REVOKED];

pub const ONCE: &str = "once";
pub const TILRESTART: &str = "tilrestart";
pub const FOREVER: &str = "forever";
pub const DURATIONS: [&str; 5] = [ONCE, "5m", "15m", TILRESTART, FOREVER];

fn now() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn new_id() -> String {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).expect("system RNG");
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = hex::encode(b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    )
}

/// Seconds a timed duration covers.
pub fn duration_seconds(d: &str) -> Option<f64> {
    match d {
        "5m" => Some(300.0),
        "15m" => Some(900.0),
        _ => None,
    }
}

/// Whether a verdict is still in effect at `at` (`tilrestart`/`forever` last until
/// their own lifecycle event; `once` and unknown durations are never in effect).
pub fn duration_in_effect(duration: Option<&str>, decided_at: Option<f64>, at: f64) -> bool {
    let Some(d) = decided_at else { return false };
    match duration {
        Some(TILRESTART) | Some(FOREVER) => true,
        Some(ONCE) | None => false,
        Some(x) => duration_seconds(x).is_some_and(|s| d + s > at),
    }
}

const SELECT: &str = "SELECT id, workspace_id, dest_host, dest_port, decision, duration, \
    requested_at, decided_at, decided_by, revoked_at, revoked_by, hmac FROM egress_consent";

fn row_json(r: &Row) -> rusqlite::Result<Value> {
    Ok(json!({
        "id": r.get::<_, String>(0)?,
        "workspace_id": r.get::<_, String>(1)?,
        "dest_host": r.get::<_, String>(2)?,
        "dest_port": r.get::<_, i64>(3)?,
        "decision": r.get::<_, String>(4)?,
        "duration": r.get::<_, Option<String>>(5)?,
        "requested_at": r.get::<_, f64>(6)?,
        "decided_at": r.get::<_, Option<f64>>(7)?,
        "decided_by": r.get::<_, Option<String>>(8)?,
        "revoked_at": r.get::<_, Option<f64>>(9)?,
        "revoked_by": r.get::<_, Option<String>>(10)?,
        "hmac": r.get::<_, Option<String>>(11)?,
    }))
}

const HMAC_COLUMNS: [&str; 11] = [
    "id",
    "workspace_id",
    "dest_host",
    "dest_port",
    "decision",
    "duration",
    "requested_at",
    "decided_at",
    "decided_by",
    "revoked_at",
    "revoked_by",
];

/// Python's `str(value)` for the column types the tag covers.
fn py_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => match n.as_f64() {
            Some(f) if n.is_f64() && f.fract() == 0.0 && f.abs() < 1e16 => format!("{f:.1}"),
            _ if n.is_f64() => format!("{}", n.as_f64().unwrap()),
            _ => n.to_string(),
        },
        other => other.to_string(),
    }
}

/// Length-prefixed canonical serialization, byte-compatible with the original's
/// `canonical_pairs("egress_consent", row, EC_HMAC_COLUMNS)`.
pub fn canonical_pairs(row: &Value) -> Vec<u8> {
    let mut parts = vec!["egress_consent".to_string()];
    for c in HMAC_COLUMNS {
        match &row[c] {
            Value::Null => parts.push(format!("{c}=n")),
            v => {
                let t = py_str(v);
                parts.push(format!("{c}={}:{t}", t.chars().count()));
            }
        }
    }
    parts.join("\0").into_bytes()
}

pub fn hmac_tag(key: &[u8], row: &Value) -> String {
    let mut m = Hmac::<Sha256>::new_from_slice(key).expect("hmac accepts any key length");
    m.update(&canonical_pairs(row));
    hex::encode(m.finalize().into_bytes())
}

impl Store {
    /// Turn on HMAC tagging of consent rows (`MSKSD_AUDIT_HMAC_KEY`).
    pub fn set_audit_key(&self, key: Option<&str>) {
        *self.audit_key.lock().unwrap_or_else(|p| p.into_inner()) =
            key.filter(|k| !k.is_empty()).map(|k| k.as_bytes().to_vec());
    }

    fn stamp(&self, db: &Connection, id: &str) -> Result<Value> {
        let mut row = by_id(db, id)?.unwrap_or(Value::Null);
        let key = self
            .audit_key
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        if let (Some(k), true) = (key, !row.is_null()) {
            let tag = hmac_tag(&k, &row);
            db.execute(
                "UPDATE egress_consent SET hmac = ?1 WHERE id = ?2",
                params![tag, id],
            )?;
            row["hmac"] = Value::String(tag);
        }
        Ok(row)
    }

    /// Insert a pending hold; `None` when one already exists for the destination.
    pub fn consent_create_request(&self, ws: &str, host: &str, port: u16) -> Result<Option<Value>> {
        let db = self.db();
        let id = new_id();
        let n = db.execute(
            "INSERT OR IGNORE INTO egress_consent (id, workspace_id, dest_host, dest_port, decision, requested_at) \
             VALUES (?1,?2,?3,?4,'pending',?5)",
            params![id, ws, host, port, now()],
        )?;
        if n == 0 {
            return Ok(None);
        }
        Ok(Some(self.stamp(&db, &id)?))
    }

    /// Record a policy row (no human): a static denial or an allow-mode record,
    /// decided at once; at most one per destination per decision.
    pub fn consent_record_policy(
        &self,
        decision: &str,
        ws: &str,
        host: &str,
        port: u16,
    ) -> Result<Option<Value>> {
        let db = self.db();
        let id = new_id();
        let t = now();
        let n = db.execute(
            "INSERT OR IGNORE INTO egress_consent (id, workspace_id, dest_host, dest_port, decision, requested_at, decided_at) \
             VALUES (?1,?2,?3,?4,?5,?6,?6)",
            params![id, ws, host, port, decision, t],
        )?;
        if n == 0 {
            return Ok(None);
        }
        Ok(Some(self.stamp(&db, &id)?))
    }

    pub fn consent_get(&self, id: &str) -> Result<Option<Value>> {
        by_id(&self.db(), id)
    }

    pub fn consent_list(
        &self,
        ws: &str,
        decision: Option<&str>,
        limit: usize,
    ) -> Result<Vec<Value>> {
        let db = self.db();
        let mut sql = format!("{SELECT} WHERE workspace_id = ?1");
        if decision.is_some() {
            sql.push_str(" AND decision = ?2");
        }
        sql.push_str(" ORDER BY requested_at DESC LIMIT ");
        sql.push_str(&limit.to_string());
        let mut st = db.prepare(&sql)?;
        let rows = match decision {
            Some(d) => st
                .query_map(params![ws, d], row_json)?
                .collect::<std::result::Result<Vec<_>, _>>()?,
            None => st
                .query_map(params![ws], row_json)?
                .collect::<std::result::Result<Vec<_>, _>>()?,
        };
        Ok(rows)
    }

    pub fn consent_count_pending(&self, ws: &str) -> Result<u64> {
        Ok(self.db().query_row(
            "SELECT COUNT(*) FROM egress_consent WHERE workspace_id = ?1 AND decision = 'pending'",
            [ws],
            |r| r.get::<_, i64>(0),
        )? as u64)
    }

    pub fn consent_has_pending(&self, ws: &str, host: &str, port: u16) -> Result<bool> {
        Ok(self
            .db()
            .query_row(
                "SELECT 1 FROM egress_consent WHERE workspace_id=?1 AND dest_host=?2 AND dest_port=?3 AND decision='pending'",
                params![ws, host, port],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    fn human_verdicts(
        &self,
        where_extra: &str,
        args: &[&dyn rusqlite::ToSql],
    ) -> Result<Vec<Value>> {
        let db = self.db();
        let sql = format!(
            "{SELECT} WHERE decision IN ('allowed','denied') AND decided_by IS NOT NULL {where_extra} \
             ORDER BY decided_at DESC"
        );
        let mut st = db.prepare(&sql)?;
        let rows = st
            .query_map(args, row_json)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    fn in_effect(r: &Value, at: f64) -> bool {
        duration_in_effect(r["duration"].as_str(), r["decided_at"].as_f64(), at)
    }

    /// The newest in-effect human verdict for one exact destination.
    pub fn consent_active_verdict(&self, ws: &str, host: &str, port: u16) -> Result<Option<Value>> {
        let rows = self.human_verdicts(
            "AND workspace_id = ?1 AND dest_host = ?2 AND dest_port = ?3",
            &[&ws, &host, &port],
        )?;
        let t = now();
        Ok(rows.into_iter().find(|r| Self::in_effect(r, t)))
    }

    /// The newest in-effect `forever` human verdict for a host (any port).
    pub fn consent_forever_verdict(&self, ws: &str, host: &str) -> Result<Option<Value>> {
        let rows = self.human_verdicts(
            "AND workspace_id = ?1 AND dest_host = ?2 AND duration = 'forever'",
            &[&ws, &host],
        )?;
        Ok(rows.into_iter().next())
    }

    /// In-effect human verdicts of a workspace (the rules view).
    pub fn consent_list_active(&self, ws: &str) -> Result<Vec<Value>> {
        let rows = self.human_verdicts("AND workspace_id = ?1", &[&ws])?;
        let t = now();
        Ok(rows.into_iter().filter(|r| Self::in_effect(r, t)).collect())
    }

    pub fn consent_forever_rows(&self, ws: &str) -> Result<Vec<Value>> {
        Ok(self
            .consent_list_active(ws)?
            .into_iter()
            .filter(|r| r["duration"] == FOREVER)
            .collect())
    }

    /// Record a decider's verdict on a pending hold; `None` if absent or not pending.
    pub fn consent_decide(
        &self,
        id: &str,
        decision: &str,
        by: &str,
        duration: &str,
    ) -> Result<Option<Value>> {
        if decision != ALLOWED && decision != DENIED {
            return Err(crate::store::StoreError::Invalid(format!(
                "invalid decision: {decision}"
            )));
        }
        if !DURATIONS.contains(&duration) {
            return Err(crate::store::StoreError::Invalid(format!(
                "invalid duration: {duration}"
            )));
        }
        let db = self.db();
        let n = db.execute(
            "UPDATE egress_consent SET decision=?1, duration=?2, decided_at=?3, decided_by=?4 \
             WHERE id=?5 AND decision='pending'",
            params![decision, duration, now(), by, id],
        )?;
        if n == 0 {
            return Ok(None);
        }
        Ok(Some(self.stamp(&db, id)?))
    }

    /// Mark an in-effect verdict revoked; `None` if the row is not one.
    pub fn consent_revoke(&self, id: &str, by: &str) -> Result<Option<Value>> {
        let db = self.db();
        let n = db.execute(
            "UPDATE egress_consent SET decision='revoked', revoked_at=?1, revoked_by=?2 \
             WHERE id=?3 AND decision IN ('allowed','denied')",
            params![now(), by, id],
        )?;
        if n == 0 {
            return Ok(None);
        }
        Ok(Some(self.stamp(&db, id)?))
    }

    /// Time out one hold (a non-persistent deny: duration `once`).
    pub fn consent_expire_pending(&self, id: &str) -> Result<bool> {
        let db = self.db();
        let n = db.execute(
            "UPDATE egress_consent SET decision='expired', duration='once', decided_at=?1 \
             WHERE id=?2 AND decision='pending'",
            params![now(), id],
        )?;
        if n > 0 {
            self.stamp(&db, id)?;
        }
        Ok(n > 0)
    }

    /// Expire every pending row (startup reaping of the previous run's holds).
    pub fn consent_expire_all_pending(&self) -> Result<usize> {
        let db = self.db();
        let ids: Vec<String> = {
            let mut st = db.prepare("SELECT id FROM egress_consent WHERE decision='pending'")?;
            st.query_map([], |r| r.get(0))?
                .collect::<std::result::Result<_, _>>()?
        };
        for id in &ids {
            db.execute(
                "UPDATE egress_consent SET decision='expired', decided_at=?1 WHERE id=?2",
                params![now(), id],
            )?;
            self.stamp(&db, id)?;
        }
        Ok(ids.len())
    }

    /// Delete decided `tilrestart` verdicts (workspace stop).
    pub fn consent_clear_tilrestart(&self, ws: &str) -> Result<usize> {
        Ok(self.db().execute(
            "DELETE FROM egress_consent WHERE workspace_id=?1 AND duration='tilrestart' \
             AND decision IN ('allowed','denied')",
            [ws],
        )?)
    }

    /// Bound the table: rows past retention or over the per-workspace cap, never
    /// those still in effect. Returns rows deleted.
    pub fn consent_prune(&self, retention_days: i64, row_cap: i64) -> Result<usize> {
        let t = now();
        let db = self.db();
        let eligible = |r: &Value| -> bool {
            let d = r["decision"].as_str().unwrap_or("");
            if d != ALLOWED && d != DENIED {
                return true;
            }
            if r["decided_by"].is_null() {
                return true;
            }
            !duration_in_effect(r["duration"].as_str(), r["decided_at"].as_f64(), t)
        };
        let ts = |r: &Value| {
            r["revoked_at"]
                .as_f64()
                .or(r["decided_at"].as_f64())
                .or(r["requested_at"].as_f64())
                .unwrap_or(0.0)
        };
        let mut st = db.prepare(&format!("{SELECT} ORDER BY workspace_id"))?;
        let rows: Vec<Value> = st
            .query_map([], row_json)?
            .collect::<std::result::Result<_, _>>()?;
        drop(st);
        let mut doomed: Vec<String> = Vec::new();
        if retention_days > 0 {
            let cutoff = t - retention_days as f64 * 86400.0;
            for r in &rows {
                if ts(r) < cutoff && eligible(r) {
                    doomed.push(r["id"].as_str().unwrap().into());
                }
            }
        }
        if row_cap > 0 {
            let mut by_ws: std::collections::BTreeMap<&str, Vec<&Value>> = Default::default();
            for r in &rows {
                let id = r["id"].as_str().unwrap();
                if !doomed.iter().any(|d| d == id) {
                    by_ws
                        .entry(r["workspace_id"].as_str().unwrap())
                        .or_default()
                        .push(r);
                }
            }
            for (_, mut list) in by_ws {
                if list.len() as i64 <= row_cap {
                    continue;
                }
                let mut excess = list.len() as i64 - row_cap;
                list.sort_by(|a, b| ts(a).total_cmp(&ts(b)));
                for r in list {
                    if excess <= 0 {
                        break;
                    }
                    if r["decision"] == PENDING || !eligible(r) {
                        continue;
                    }
                    doomed.push(r["id"].as_str().unwrap().into());
                    excess -= 1;
                }
            }
        }
        for id in &doomed {
            db.execute("DELETE FROM egress_consent WHERE id = ?1", [id])?;
        }
        Ok(doomed.len())
    }
}

fn by_id(db: &Connection, id: &str) -> Result<Option<Value>> {
    Ok(db
        .query_row(&format!("{SELECT} WHERE id = ?1"), [id], row_json)
        .optional()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle_and_dedup() {
        let s = Store::open_in_memory().unwrap();
        let r = s
            .consent_create_request("w", "a.com", 443)
            .unwrap()
            .unwrap();
        assert_eq!(r["decision"], "pending");
        assert!(
            s.consent_create_request("w", "a.com", 443)
                .unwrap()
                .is_none()
        );
        assert!(s.consent_has_pending("w", "a.com", 443).unwrap());
        assert_eq!(s.consent_count_pending("w").unwrap(), 1);
        let id = r["id"].as_str().unwrap();
        let d = s
            .consent_decide(id, "allowed", "token", "forever")
            .unwrap()
            .unwrap();
        assert_eq!(d["decision"], "allowed");
        assert!(
            s.consent_decide(id, "denied", "token", "once")
                .unwrap()
                .is_none()
        );
        assert!(
            s.consent_active_verdict("w", "a.com", 443)
                .unwrap()
                .is_some()
        );
        assert!(s.consent_forever_verdict("w", "a.com").unwrap().is_some());
        assert_eq!(s.consent_forever_rows("w").unwrap().len(), 1);
        assert!(s.consent_revoke(id, "token").unwrap().is_some());
        assert!(
            s.consent_active_verdict("w", "a.com", 443)
                .unwrap()
                .is_none()
        );
        assert!(s.consent_revoke(id, "token").unwrap().is_none());
    }

    #[test]
    fn once_and_timed_and_tilrestart() {
        let s = Store::open_in_memory().unwrap();
        for (h, dur) in [("o", "once"), ("t", "5m"), ("r", "tilrestart")] {
            let r = s.consent_create_request("w", h, 1).unwrap().unwrap();
            s.consent_decide(r["id"].as_str().unwrap(), "allowed", "token", dur)
                .unwrap();
        }
        let active: Vec<_> = s.consent_list_active("w").unwrap();
        assert_eq!(active.len(), 2, "once is consumed");
        assert_eq!(s.consent_clear_tilrestart("w").unwrap(), 1);
        assert_eq!(s.consent_list_active("w").unwrap().len(), 1);
    }

    #[test]
    fn policy_rows_dedup_and_expiry() {
        let s = Store::open_in_memory().unwrap();
        assert!(
            s.consent_record_policy("denied", "w", "x", 80)
                .unwrap()
                .is_some()
        );
        assert!(
            s.consent_record_policy("denied", "w", "x", 80)
                .unwrap()
                .is_none()
        );
        assert!(
            s.consent_list_active("w").unwrap().is_empty(),
            "policy rows are not rules"
        );
        let r = s.consent_create_request("w", "y", 80).unwrap().unwrap();
        assert!(s.consent_expire_pending(r["id"].as_str().unwrap()).unwrap());
        assert_eq!(s.consent_list("w", Some("expired"), 10).unwrap().len(), 1);
        assert_eq!(s.consent_list("w", None, 10).unwrap().len(), 2);
    }

    #[test]
    fn prune_keeps_rows_in_effect() {
        let s = Store::open_in_memory().unwrap();
        for i in 0..5 {
            let r = s
                .consent_create_request("w", &format!("h{i}"), 1)
                .unwrap()
                .unwrap();
            let dur = if i == 0 { "forever" } else { "once" };
            s.consent_decide(r["id"].as_str().unwrap(), "allowed", "t", dur)
                .unwrap();
        }
        assert_eq!(s.consent_prune(0, 2).unwrap(), 3);
        assert_eq!(s.consent_forever_rows("w").unwrap().len(), 1);
    }

    #[test]
    fn hmac_stamps_when_keyed() {
        let s = Store::open_in_memory().unwrap();
        s.set_audit_key(Some("k"));
        let r = s.consent_create_request("w", "a", 1).unwrap().unwrap();
        let tag = r["hmac"].as_str().unwrap().to_string();
        assert_eq!(tag.len(), 64);
        let mut again = s.consent_get(r["id"].as_str().unwrap()).unwrap().unwrap();
        assert_eq!(again["hmac"], tag.as_str());
        again["hmac"] = Value::Null;
        assert_eq!(hmac_tag(b"k", &again), tag);
        // The canonical form is length-prefixed with `n` for NULL.
        let c = String::from_utf8(canonical_pairs(&again)).unwrap();
        assert!(c.contains("\0decided_by=n\0") && c.contains("\0dest_host=1:a\0"));
    }
}
