//! Authentication (original: `msks.server.api.deps`, `localsocket`).
//!
//! The unix socket authenticates by peer credentials: the daemon's own uid
//! passes, and so does any member of the socket file's group. The TCP
//! listener (and a unix peer outside both) needs a bearer token. The caller's
//! uid is the peer uid on the socket and the daemon's own uid on TCP.

use axum::extract::FromRequestParts;
use axum::http::{StatusCode, header, request::Parts};
use std::sync::Arc;

use crate::api::{ApiError, AppState};
use msks_store::{Viewer, daemon_uid};

/// How the request arrived; set by the per-listener middleware.
#[derive(Clone, Debug)]
pub enum Transport {
    Tcp,
    Unix {
        uid: u32,
        gid: u32,
        socket_gid: Option<u32>,
    },
}

/// The authenticated caller's uid.
#[derive(Clone, Copy, Debug)]
pub struct Caller(pub u32);

impl Caller {
    pub fn viewer(self) -> Viewer {
        Viewer::Uid(self.0)
    }
    /// Operator-only verbs: root or the daemon's own uid.
    pub fn operator_only(self) -> Result<(), ApiError> {
        if self.0 == 0 || self.0 == daemon_uid() {
            Ok(())
        } else {
            Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "this verb is for the operator (root or the daemon's account)",
            ))
        }
    }
}

/// Whether `uid` belongs to group `gid`, the way login resolves it.
pub fn user_in_group(uid: u32, primary_gid: u32, gid: u32) -> bool {
    if primary_gid == gid {
        return true;
    }
    // SAFETY: getpwuid/getgrouplist use libc's own buffers; the group array
    // is sized by the first call's count.
    unsafe {
        let pw = libc::getpwuid(uid);
        if pw.is_null() {
            return false;
        }
        let mut n: libc::c_int = 32;
        let mut groups = vec![0 as libc::gid_t; n as usize];
        let mut rc = libc::getgrouplist(
            (*pw).pw_name,
            primary_gid as libc::gid_t,
            groups.as_mut_ptr(),
            &mut n,
        );
        if rc < 0 {
            groups = vec![0 as libc::gid_t; n as usize];
            rc = libc::getgrouplist(
                (*pw).pw_name,
                primary_gid as libc::gid_t,
                groups.as_mut_ptr(),
                &mut n,
            );
        }
        rc >= 0 && groups[..n as usize].contains(&(gid as libc::gid_t))
    }
}

fn local_peer_ok(t: &Transport) -> Option<u32> {
    match t {
        Transport::Tcp => None,
        Transport::Unix {
            uid,
            gid,
            socket_gid,
        } => {
            if *uid == daemon_uid() {
                return Some(*uid);
            }
            match socket_gid {
                Some(sg) if user_in_group(*uid, *gid, *sg) => Some(*uid),
                _ => None,
            }
        }
    }
}

impl FromRequestParts<Arc<AppState>> for Caller {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, ApiError> {
        let transport = parts
            .extensions
            .get::<Transport>()
            .cloned()
            .unwrap_or(Transport::Tcp);
        if let Some(uid) = local_peer_ok(&transport) {
            return Ok(Caller(uid));
        }
        let auth = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let (scheme, token) = auth.split_once(' ').unwrap_or(("", ""));
        if !scheme.eq_ignore_ascii_case("bearer") || token.is_empty() {
            return Err(ApiError::new(
                StatusCode::UNAUTHORIZED,
                "missing bearer token",
            ));
        }
        let store = state.store.clone();
        let token = token.to_string();
        let valid = tokio::task::spawn_blocking(move || store.token_valid(&token))
            .await
            .map_err(ApiError::internal)?
            .map_err(ApiError::internal)?;
        if !valid {
            return Err(ApiError::new(
                StatusCode::UNAUTHORIZED,
                "invalid or revoked token",
            ));
        }
        Ok(Caller(match transport {
            Transport::Unix { uid, .. } => uid,
            Transport::Tcp => daemon_uid(),
        }))
    }
}
