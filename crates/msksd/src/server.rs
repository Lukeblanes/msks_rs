//! Listeners: the unix socket (peer credentials) and HTTPS on TCP.

use axum::Router;
use axum::extract::connect_info::{ConnectInfo, Connected};
use axum::http::Request;
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::serve::IncomingStream;
use std::net::SocketAddr;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;
use tokio::net::UnixListener;

use crate::api::{AppState, router};
use crate::auth::Transport;
use crate::tls;

#[derive(Clone, Debug)]
pub struct UdsInfo {
    uid: u32,
    gid: u32,
}

impl Connected<IncomingStream<'_, UnixListener>> for UdsInfo {
    fn connect_info(stream: IncomingStream<'_, UnixListener>) -> Self {
        match stream.io().peer_cred() {
            Ok(c) => UdsInfo {
                uid: c.uid(),
                gid: c.gid(),
            },
            // No credential: an uid nobody holds, so only a token can pass.
            Err(_) => UdsInfo {
                uid: u32::MAX,
                gid: u32::MAX,
            },
        }
    }
}

async fn unix_transport(
    socket_gid: Option<u32>,
    ConnectInfo(info): ConnectInfo<UdsInfo>,
    mut req: Request<axum::body::Body>,
    next: Next,
) -> Response {
    req.extensions_mut().insert(Transport::Unix {
        uid: info.uid,
        gid: info.gid,
        socket_gid,
    });
    next.run(req).await
}

async fn tcp_transport(mut req: Request<axum::body::Body>, next: Next) -> Response {
    req.extensions_mut().insert(Transport::Tcp);
    next.run(req).await
}

fn chgrp(path: &Path, group: &str, mode: u32) -> anyhow::Result<u32> {
    let c = std::ffi::CString::new(group)?;
    // SAFETY: getgrnam returns a pointer into libc's static buffer; read at once.
    let gid = unsafe {
        let g = libc::getgrnam(c.as_ptr());
        if g.is_null() {
            anyhow::bail!("MSKSD_SOCKET_GROUP: no such group: {group}");
        }
        (*g).gr_gid
    };
    let p = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())?;
    // SAFETY: valid NUL-terminated path; uid -1 keeps the owner.
    if unsafe { libc::chown(p.as_ptr(), u32::MAX, gid) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    Ok(gid)
}

/// Bind and serve the unix socket until the task is dropped.
pub async fn serve_unix(state: Arc<AppState>, path: &Path) -> anyhow::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let _ = std::fs::remove_file(path);
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    let mut socket_gid = std::fs::metadata(path)?.gid();
    if let Some(group) = &state.server.socket_group {
        socket_gid = chgrp(path, group, 0o660)?;
        if let Some(dir) = path.parent() {
            chgrp(dir, group, 0o750)?;
        }
    }
    tracing::info!("serving the API on unix:{}", path.display());
    let app: Router = router(state).layer(middleware::from_fn(move |ci, req, next| {
        unix_transport(Some(socket_gid), ci, req, next)
    }));
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<UdsInfo>(),
    )
    .await?;
    Ok(())
}

/// Serve HTTPS + WSS on `host:port` with the daemon's CA-signed certificate.
pub async fn serve_tcp(state: Arc<AppState>) -> anyhow::Result<()> {
    let s = &state.server;
    let files = tls::ensure_tls(
        &s.state_dir,
        &s.host,
        s.tls_cert.as_deref(),
        s.tls_key.as_deref(),
    )?;
    let config =
        axum_server::tls_rustls::RustlsConfig::from_pem_file(&files.cert, &files.key).await?;
    let ip: std::net::IpAddr = s.host.parse().or_else(|_| {
        std::net::ToSocketAddrs::to_socket_addrs(&(s.host.as_str(), s.port))
            .ok()
            .and_then(|mut a| a.next())
            .map(|a| a.ip())
            .ok_or_else(|| anyhow::anyhow!("cannot resolve MSKSD_HOST {:?}", s.host))
    })?;
    let addr = SocketAddr::new(ip, s.port);
    tracing::info!(
        "serving the API on https://{addr} (CA: {})",
        files.ca.display()
    );
    let app = router(state.clone()).layer(middleware::from_fn(tcp_transport));
    axum_server::bind_rustls(addr, config)
        .serve(app.into_make_service())
        .await?;
    Ok(())
}
