//! The secret interceptor (original: `interceptor/*`, a mitmproxy embedding;
//! here a small transparent HTTP/1.1 proxy on hyper + rustls).
//!
//! One listener per armed workspace on `tap_ip:interceptor_port`; nft
//! redirects the guest's tcp 80/443 to it (`msks-net`). A workspace is armed
//! while at least one live placeholder covers it. Per connection:
//! gate by name (egress consent), splice when no placeholder covers the
//! name, otherwise terminate TLS with a leaf from our CA and swap sentinels
//! in headers and query for the secret. Only HTTP/1.1 is spoken to the
//! guest (ALPN `http/1.1`); h2 and upgrades are deferred.

use std::collections::HashMap;
use std::convert::Infallible;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use base64::Engine;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::header::{HeaderName, HeaderValue};
use hyper::http::request::Parts;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use msks_core::egress::{EgressPolicy, ports_for};
use msks_core::settings::NetSettings;
use msks_net::consent::{ConsentPort, Verdict};
use msks_net::manager::NetManager;
use msks_store::{Store, Viewer};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use serde_json::json;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::events::EventHub;
use crate::secrets::{PROBE_HOST, SecretState};
use crate::tls;

pub const CA_CERT: &str = "interceptor-ca.crt";
pub const CA_KEY: &str = "interceptor-ca.key";

const MSG_DENIED: &str =
    "msks: egress consent denied this destination; the request was not forwarded.\n";
const MSG_LOCKED: &str = "msks: locked: no operator session within the unlock window; unlock the secret store from a client; the request was not forwarded.\n";
const MSG_UNAVAILABLE: &str =
    "msks: the secret service is unavailable; the request was not forwarded.\n";
const MSG_UPSTREAM: &str = "msks: could not reach the destination.\n";

type Body = BoxBody<Bytes, hyper::Error>;

/// One placeholder as the proxy sees it for a given workspace.
#[derive(Clone, Debug)]
pub struct Entry {
    pub id: i64,
    pub name: String,
    pub sentinel: String,
    pub backend_ref: String,
    pub owner: u32,
    pub dests: Vec<String>,
    /// Whether the placeholder covers this workspace; the others are kept
    /// only to announce sightings (`dests` is never consulted for them).
    pub covers: bool,
}

struct ArmedListener {
    ip: Ipv4Addr,
    handle: JoinHandle<()>,
}

struct Ca {
    cert: rcgen::Certificate,
    key: rcgen::KeyPair,
}

pub struct Interceptor {
    store: Store,
    hub: Arc<EventHub>,
    consent: Arc<dyn ConsentPort>,
    net: Option<Arc<NetManager>>,
    secrets: Arc<SecretState>,
    settings: NetSettings,
    ca: Ca,
    leaves: Mutex<HashMap<String, Arc<rustls::ServerConfig>>>,
    entries: RwLock<HashMap<String, Arc<Vec<Entry>>>>,
    armed: tokio::sync::Mutex<HashMap<String, ArmedListener>>,
    kick: tokio::sync::Notify,
    upstream: RwLock<Arc<rustls::ClientConfig>>,
    http_deny: Vec<HttpRule>,
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    #[allow(deprecated)]
    Arc::new(rustls::crypto::ring::default_provider())
}

fn load_ca(dir: &Path) -> anyhow::Result<Ca> {
    std::fs::create_dir_all(dir)?;
    let (cp, kp) = (dir.join(CA_CERT), dir.join(CA_KEY));
    if !cp.exists() || !kp.exists() {
        let (c, k, ..) = tls::generate_ca_cn("msks interceptor CA")?;
        tls::write(&cp, &c, 0o644)?;
        tls::write(&kp, &k, 0o600)?;
    }
    let key = rcgen::KeyPair::from_pem(&std::fs::read_to_string(&kp)?)?;
    // The signing handle is rebuilt from the stored key; verification chains
    // on subject and key, both unchanged.
    let cert = tls::ca_params_cn("msks interceptor CA").self_signed(&key)?;
    Ok(Ca { cert, key })
}

pub(crate) fn client_config(extra: &[CertificateDer<'static>]) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    let bundle = std::env::var("SSL_CERT_FILE")
        .unwrap_or_else(|_| "/etc/ssl/certs/ca-certificates.crt".into());
    if let Ok(f) = std::fs::File::open(bundle) {
        let certs: Vec<_> = rustls_pemfile::certs(&mut io::BufReader::new(f))
            .filter_map(Result::ok)
            .collect();
        roots.add_parsable_certificates(certs);
    }
    for c in extra {
        let _ = roots.add(c.clone());
    }
    let mut c = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    c.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(c)
}

fn pem_chain(pem: &str) -> Vec<CertificateDer<'static>> {
    rustls_pemfile::certs(&mut pem.as_bytes())
        .filter_map(Result::ok)
        .collect()
}

fn server_config(cert_pem: &str, key_pem: &str) -> anyhow::Result<Arc<rustls::ServerConfig>> {
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_pem.as_bytes())?
        .ok_or_else(|| anyhow::anyhow!("no private key"))?;
    let mut c = rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(pem_chain(cert_pem), key)?;
    c.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(c))
}

// ---- pure helpers -------------------------------------------------------

/// The SNI host name in a TLS ClientHello record, if any.
pub fn parse_sni(b: &[u8]) -> Option<String> {
    fn take<'a>(b: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
        if b.len() < n {
            return None;
        }
        let (h, t) = b.split_at(n);
        *b = t;
        Some(h)
    }
    fn u16_of(b: &mut &[u8]) -> Option<usize> {
        let x = take(b, 2)?;
        Some(u16::from_be_bytes([x[0], x[1]]) as usize)
    }
    let mut b = b;
    if take(&mut b, 1)? != [0x16] {
        return None;
    }
    take(&mut b, 2)?;
    let rec = u16_of(&mut b)?;
    let mut b = &b[..b.len().min(rec)];
    if take(&mut b, 1)? != [0x01] {
        return None;
    }
    take(&mut b, 3 + 2 + 32)?;
    let sid = take(&mut b, 1)?[0] as usize;
    take(&mut b, sid)?;
    let cs = u16_of(&mut b)?;
    take(&mut b, cs)?;
    let cm = take(&mut b, 1)?[0] as usize;
    take(&mut b, cm)?;
    let ext_len = u16_of(&mut b)?;
    let mut ext = take(&mut b, ext_len)?;
    while ext.len() >= 4 {
        let ty = u16_of(&mut ext)?;
        let len = u16_of(&mut ext)?;
        let mut body = take(&mut ext, len)?;
        if ty == 0 {
            let _list = u16_of(&mut body)?;
            while !body.is_empty() {
                let nt = take(&mut body, 1)?[0];
                let nl = u16_of(&mut body)?;
                let name = take(&mut body, nl)?;
                if nt == 0 {
                    return String::from_utf8(name.to_vec())
                        .ok()
                        .map(|s| s.to_ascii_lowercase());
                }
            }
        }
    }
    None
}

/// Whether `host` is one a placeholder's `dests` names (exact, or a
/// `.suffix` entry covering its subdomains).
pub fn dest_covers(dests: &[String], host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    dests.iter().any(|d| {
        let d = d.to_ascii_lowercase();
        let d = d
            .rsplit_once(':')
            .map_or(d.as_str(), |(h, _)| h)
            .to_string();
        match d.strip_prefix('.') {
            Some(sfx) => host == sfx || host.ends_with(&d),
            None => host == d,
        }
    })
}

/// `*` matches within one `sep`-delimited piece, `**` anything.
fn glob(pat: &str, text: &str, sep: char) -> bool {
    fn go(p: &[u8], t: &[u8], sep: u8) -> bool {
        match p.first() {
            None => t.is_empty(),
            Some(b'*') if p.get(1) == Some(&b'*') => {
                (0..=t.len()).any(|i| go(&p[2..], &t[i..], sep))
            }
            Some(b'*') => {
                let mut i = 0;
                loop {
                    if go(&p[1..], &t[i..], sep) {
                        return true;
                    }
                    if i >= t.len() || t[i] == sep {
                        return false;
                    }
                    i += 1;
                }
            }
            Some(c) => t.first() == Some(c) && go(&p[1..], &t[1..], sep),
        }
    }
    go(pat.as_bytes(), text.as_bytes(), sep as u8)
}

/// One sbx-style HTTP deny rule: `[METHOD ]host[/path][?query]`.
#[derive(Clone, Debug, PartialEq)]
pub struct HttpRule {
    raw: String,
    method: Option<String>,
    host: String,
    path: Option<String>,
    query: Option<String>,
}

impl HttpRule {
    pub fn parse(raw: &str) -> Option<Self> {
        let raw = raw.trim();
        let (method, rest) = match raw.split_once(' ') {
            Some((m, r)) if m.chars().all(|c| c.is_ascii_uppercase()) => {
                (Some(m.to_string()), r.trim())
            }
            _ => (None, raw),
        };
        let (rest, query) = match rest.split_once('?') {
            Some((a, q)) => (a, Some(q.to_string())),
            None => (rest, None),
        };
        let (host, path) = match rest.split_once('/') {
            Some((h, p)) => (h, Some(format!("/{p}"))),
            None => (rest, None),
        };
        (!host.is_empty()).then(|| Self {
            raw: raw.to_string(),
            method,
            host: host.to_ascii_lowercase(),
            path,
            query,
        })
    }

    pub fn matches(&self, method: &str, host: &str, path: &str, query: &str) -> bool {
        self.method.as_deref().is_none_or(|m| m == method)
            && glob(&self.host, &host.to_ascii_lowercase(), '.')
            && self.path.as_deref().is_none_or(|p| glob(p, path, '/'))
            && self.query.as_deref().is_none_or(|q| query.contains(q))
    }
}

fn port_in(ports: &Option<Vec<u16>>, port: u16) -> bool {
    ports.as_ref().is_none_or(|p| p.contains(&port))
}

/// The allow list's verdict for a destination named `host` on `port`.
pub fn allowlisted(pol: &EgressPolicy, host: &str, port: u16) -> bool {
    let host = host.to_ascii_lowercase();
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return pol
            .ip_specs()
            .iter()
            .any(|s| s.matches(ip) && s.port.is_none_or(|p| p == port));
    }
    port_in(&ports_for(&host, &pol.host_specs()), port)
}

fn replace_bytes(hay: &[u8], needle: &[u8], rep: &[u8]) -> Option<Vec<u8>> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    let mut out = Vec::with_capacity(hay.len());
    let (mut i, mut hit) = (0, false);
    while i < hay.len() {
        if hay[i..].starts_with(needle) {
            out.extend_from_slice(rep);
            i += needle.len();
            hit = true;
        } else {
            out.push(hay[i]);
            i += 1;
        }
    }
    hit.then_some(out)
}

fn text(status: u16, body: &str) -> Response<Body> {
    let mut r = Response::new(
        Full::new(Bytes::from(body.to_string()))
            .map_err(|never| match never {})
            .boxed(),
    );
    *r.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
    r.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    r
}

/// `SO_ORIGINAL_DST`: where the guest meant to connect before nft redirected.
fn original_dst(s: &TcpStream) -> io::Result<SocketAddrV4> {
    // SAFETY: zeroed sockaddr_in is a valid value; the length is passed.
    let mut a: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    // SAFETY: fd is live and the out-pointers match `len`.
    let rc = unsafe {
        libc::getsockopt(
            s.as_raw_fd(),
            libc::SOL_IP,
            80, // SO_ORIGINAL_DST
            (&mut a as *mut libc::sockaddr_in).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(SocketAddrV4::new(
        Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr)),
        u16::from_be(a.sin_port),
    ))
}

/// Peek until the whole first TLS record is readable (or the first bytes of
/// a plain request are), without consuming anything.
async fn peek_hello(tcp: &TcpStream, buf: &mut [u8]) -> io::Result<usize> {
    for _ in 0..1000 {
        let n = tcp.peek(buf).await?;
        if n == 0 || buf[0] != 0x16 {
            return Ok(n);
        }
        if n >= 5 {
            let need = 5 + u16::from_be_bytes([buf[3], buf[4]]) as usize;
            if n >= need.min(buf.len()) {
                return Ok(n);
            }
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    Err(io::Error::new(io::ErrorKind::TimedOut, "no client hello"))
}

// ---- per-connection state -----------------------------------------------

struct Ctx {
    ws: String,
    /// TLS server name; `None` for plain HTTP.
    sni: Option<String>,
    dst: SocketAddrV4,
    denied: bool,
}

#[derive(Default)]
struct Conn {
    verdicts: Mutex<HashMap<(String, u16), bool>>,
    up: tokio::sync::Mutex<Option<(String, hyper::client::conn::http1::SendRequest<Incoming>)>>,
}

impl Interceptor {
    pub fn new(
        store: Store,
        hub: Arc<EventHub>,
        consent: Arc<dyn ConsentPort>,
        net: Option<Arc<NetManager>>,
        secrets: Arc<SecretState>,
        settings: NetSettings,
        state_dir: &Path,
    ) -> anyhow::Result<Arc<Self>> {
        Ok(Arc::new(Self {
            store,
            hub,
            consent,
            net,
            secrets,
            ca: load_ca(state_dir)?,
            leaves: Default::default(),
            entries: Default::default(),
            armed: Default::default(),
            kick: Default::default(),
            upstream: RwLock::new(client_config(&[])),
            http_deny: settings
                .http_deny
                .iter()
                .filter_map(|r| HttpRule::parse(r))
                .collect(),
            settings,
        }))
    }

    /// The CA certificate the guest must trust (PEM).
    pub fn ca_pem(&self) -> String {
        self.ca.cert.pem()
    }

    /// Ask the reconcile loop to re-evaluate now (a placeholder changed).
    pub fn kick(&self) {
        self.kick.notify_one();
    }

    pub fn spawn(self: &Arc<Self>) {
        if self.net.is_none() {
            return;
        }
        let me = self.clone();
        tokio::spawn(async move {
            me.start_probe().await;
            loop {
                me.reconcile().await;
                tokio::select! {
                    _ = me.kick.notified() => {}
                    _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                }
            }
        });
    }

    fn leaf_config(&self, host: &str) -> anyhow::Result<Arc<rustls::ServerConfig>> {
        if let Some(c) = self.leaves.lock().unwrap().get(host) {
            return Ok(c.clone());
        }
        let (c, k) = tls::generate_leaf(&self.ca.cert, &self.ca.key, host)?;
        let cfg = server_config(&c, &k)?;
        let mut g = self.leaves.lock().unwrap();
        if g.len() > 512 {
            g.clear();
        }
        g.insert(host.to_string(), cfg.clone());
        Ok(cfg)
    }

    // ---- arming ---------------------------------------------------------

    fn entries_of(&self, ws: &str) -> Arc<Vec<Entry>> {
        self.entries
            .read()
            .unwrap()
            .get(ws)
            .cloned()
            .unwrap_or_default()
    }

    async fn reconcile(self: &Arc<Self>) {
        let Some(net) = self.net.clone() else { return };
        let store = self.store.clone();
        let loaded = tokio::task::spawn_blocking(move || {
            Ok::<_, msks_store::StoreError>((
                store.list_placeholders(Viewer::Daemon)?,
                store.list_workspaces(Viewer::Daemon)?,
            ))
        })
        .await;
        let Ok(Ok((rows, workspaces))) = loaded else {
            return;
        };
        let attached = net.attached();
        let port = self.settings.interceptor_port;
        let mut live = std::collections::HashSet::new();
        for (ws, att, current) in attached {
            let Some(w) = workspaces.iter().find(|w| w.id == ws) else {
                continue;
            };
            let mut list = Vec::new();
            for r in &rows {
                let owner = r["owner_uid"].as_u64().unwrap_or(0) as u32;
                let wss: Vec<String> = r["workspaces"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default();
                let covers = owner == w.owner_uid
                    && if wss.is_empty() {
                        w.secret_coverage != "scoped"
                    } else {
                        wss.contains(&ws)
                    };
                list.push(Entry {
                    id: r["id"].as_i64().unwrap_or(0),
                    name: r["name"].as_str().unwrap_or("").into(),
                    sentinel: r["sentinel"].as_str().unwrap_or("").into(),
                    backend_ref: r["backend_ref"].as_str().unwrap_or("").into(),
                    owner,
                    dests: if covers {
                        r["dests"]
                            .as_array()
                            .map(|a| {
                                a.iter()
                                    .filter_map(|v| v.as_str().map(String::from))
                                    .collect()
                            })
                            .unwrap_or_default()
                    } else {
                        Vec::new()
                    },
                    covers,
                });
            }
            let armed = list.iter().any(|e| e.covers);
            self.entries
                .write()
                .unwrap()
                .insert(ws.clone(), Arc::new(list));
            let mut a = self.armed.lock().await;
            if armed {
                live.insert(ws.clone());
                let stale = a
                    .get(&ws)
                    .is_none_or(|l| l.ip != att.tap_ip || l.handle.is_finished());
                if stale {
                    if let Some(old) = a.remove(&ws) {
                        old.handle.abort();
                    }
                    match TcpListener::bind((att.tap_ip, port)).await {
                        Ok(l) => {
                            let me = self.clone();
                            let w2 = ws.clone();
                            let handle = tokio::spawn(async move {
                                loop {
                                    let Ok((s, _)) = l.accept().await else {
                                        break;
                                    };
                                    let (me, ws) = (me.clone(), w2.clone());
                                    tokio::spawn(async move {
                                        if let Ok(dst) = original_dst(&s) {
                                            me.serve_conn(ws, s, dst).await;
                                        }
                                    });
                                }
                            });
                            a.insert(
                                ws.clone(),
                                ArmedListener {
                                    ip: att.tap_ip,
                                    handle,
                                },
                            );
                        }
                        Err(e) => {
                            tracing::warn!("interceptor bind {}:{port}: {e}", att.tap_ip);
                            continue;
                        }
                    }
                }
                if current != Some(port)
                    && let Err(e) = net.apply_interception(&ws, Some(port)).await
                {
                    tracing::warn!("arming {ws}: {e}");
                }
            } else {
                if current.is_some()
                    && let Err(e) = net.apply_interception(&ws, None).await
                {
                    tracing::warn!("disarming {ws}: {e}");
                }
                if let Some(old) = a.remove(&ws) {
                    old.handle.abort();
                }
            }
        }
        let mut a = self.armed.lock().await;
        a.retain(|ws, l| {
            let keep = live.contains(ws);
            if !keep {
                l.handle.abort();
            }
            keep
        });
        self.entries
            .write()
            .unwrap()
            .retain(|ws, _| live.contains(ws));
    }

    // ---- the probe service ------------------------------------------------

    /// `secretprobe.msks`: a basic-auth HTTPS endpoint answering `ok`, run on
    /// the host loopback. Its CA is private to this process and trusted only
    /// by the proxy's upstream side.
    async fn start_probe(self: &Arc<Self>) {
        let Ok((ca_pem, _, ca, key)) = tls::generate_ca_cn("msks probe CA") else {
            return;
        };
        let Ok((c, k)) = tls::generate_leaf(&ca, &key, PROBE_HOST) else {
            return;
        };
        let Ok(cfg) = server_config(&c, &k) else {
            return;
        };
        *self.upstream.write().unwrap() = client_config(&pem_chain(&ca_pem));
        let l = match TcpListener::bind((Ipv4Addr::LOCALHOST, self.settings.probe_port)).await {
            Ok(l) => l,
            Err(e) => {
                tracing::warn!("probe bind: {e}");
                return;
            }
        };
        let acceptor = TlsAcceptor::from(cfg);
        tokio::spawn(async move {
            loop {
                let Ok((s, _)) = l.accept().await else { break };
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(t) = acc.accept(s).await else { return };
                    let svc = service_fn(|req: Request<Incoming>| async move {
                        let want = format!(
                            "Basic {}",
                            base64::engine::general_purpose::STANDARD.encode(b"msks:msks")
                        );
                        let ok = req
                            .headers()
                            .get(hyper::header::AUTHORIZATION)
                            .is_some_and(|v| v.as_bytes() == want.as_bytes());
                        Ok::<_, Infallible>(if ok {
                            text(200, "ok")
                        } else {
                            let mut r = text(401, "unauthorized");
                            r.headers_mut().insert(
                                hyper::header::WWW_AUTHENTICATE,
                                HeaderValue::from_static("Basic realm=\"msks probe\""),
                            );
                            r
                        })
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(t), svc)
                        .await;
                });
            }
        });
    }

    // ---- the gate -----------------------------------------------------------

    /// Egress consent for a destination named `host` on `port`.
    pub async fn gate(&self, ws: &str, host: &str, port: u16) -> bool {
        let pol = self.consent.policy(ws);
        if !pol.gated() {
            return true;
        }
        let rem = self.consent.remembered(ws, Some(host), port);
        if matches!(rem, Some(Verdict::Deny { .. })) {
            return false;
        }
        if allowlisted(&pol, host, port) || matches!(rem, Some(Verdict::Allow { .. })) {
            return true;
        }
        if !pol.interactive() {
            return false;
        }
        matches!(
            self.consent.hold(ws, host, port).await,
            Verdict::Allow { .. }
        )
    }

    // ---- connections ----------------------------------------------------------

    /// Serve one redirected guest connection whose original destination is `dst`.
    pub async fn serve_conn(self: Arc<Self>, ws: String, tcp: TcpStream, dst: SocketAddrV4) {
        let r =
            tokio::time::timeout(Duration::from_secs(3600), self.conn_inner(ws, tcp, dst)).await;
        if let Ok(Err(e)) = r {
            tracing::debug!("interceptor connection: {e}");
        }
    }

    fn upstream_addr(&self, host: &str, dst: SocketAddrV4) -> SocketAddr {
        if host == PROBE_HOST {
            (Ipv4Addr::LOCALHOST, self.settings.probe_port).into()
        } else {
            dst.into()
        }
    }

    async fn conn_inner(
        self: Arc<Self>,
        ws: String,
        tcp: TcpStream,
        dst: SocketAddrV4,
    ) -> io::Result<()> {
        let mut buf = [0u8; 8192];
        let n = tokio::time::timeout(Duration::from_secs(10), peek_hello(&tcp, &mut buf))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "hello"))??;
        if n == 0 {
            return Ok(());
        }
        if buf[0] != 0x16 {
            let ctx = Ctx {
                ws,
                sni: None,
                dst,
                denied: false,
            };
            return self.serve_http(tcp, ctx, false).await;
        }
        let sni = parse_sni(&buf[..n]);
        let host = sni.clone().unwrap_or_else(|| dst.ip().to_string());
        let allowed = self.gate(&ws, &host, dst.port()).await;
        if !allowed && sni.is_none() {
            return Ok(());
        }
        let covered = allowed
            && self
                .entries_of(&ws)
                .iter()
                .any(|e| e.covers && dest_covers(&e.dests, &host));
        if allowed && !covered {
            let mut up = TcpStream::connect(self.upstream_addr(&host, dst)).await?;
            let mut tcp = tcp;
            tokio::io::copy_bidirectional(&mut tcp, &mut up).await?;
            return Ok(());
        }
        // Denied: terminate TLS anyway so the guest reads a 403, not a reset.
        let cfg = self
            .leaf_config(&host)
            .map_err(|e| io::Error::other(e.to_string()))?;
        let tls = TlsAcceptor::from(cfg).accept(tcp).await?;
        let ctx = Ctx {
            ws,
            sni,
            dst,
            denied: !allowed,
        };
        self.serve_http(tls, ctx, true).await
    }

    async fn serve_http<S>(self: Arc<Self>, io: S, ctx: Ctx, _tls: bool) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let ctx = Arc::new(ctx);
        let conn = Arc::new(Conn::default());
        let me = self.clone();
        let svc = service_fn(move |req| {
            let (me, ctx, conn) = (me.clone(), ctx.clone(), conn.clone());
            async move { Ok::<_, Infallible>(me.request(&ctx, &conn, req).await) }
        });
        hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(io), svc)
            .await
            .map_err(io::Error::other)
    }

    async fn request(&self, ctx: &Ctx, conn: &Conn, req: Request<Incoming>) -> Response<Body> {
        let (mut parts, body) = req.into_parts();
        let host = ctx.sni.clone().unwrap_or_else(|| {
            parts
                .headers
                .get(hyper::header::HOST)
                .and_then(|h| h.to_str().ok())
                .map(|h| {
                    h.rsplit_once(':')
                        .map_or(h, |(a, _)| a)
                        .to_ascii_lowercase()
                })
                .unwrap_or_else(|| ctx.dst.ip().to_string())
        });
        let port = ctx.dst.port();
        let allowed = if ctx.denied {
            false
        } else {
            let known = conn
                .verdicts
                .lock()
                .unwrap()
                .get(&(host.clone(), port))
                .copied();
            match known {
                Some(v) => v,
                None => {
                    let v = self.gate(&ctx.ws, &host, port).await;
                    conn.verdicts
                        .lock()
                        .unwrap()
                        .insert((host.clone(), port), v);
                    v
                }
            }
        };
        if !allowed {
            return text(403, MSG_DENIED);
        }
        if let Some(r) = self.http_deny.iter().find(|r| {
            r.matches(
                parts.method.as_str(),
                &host,
                parts.uri.path(),
                parts.uri.query().unwrap_or(""),
            )
        }) {
            tracing::info!("http rule denied {} {host}: {}", parts.method, r.raw);
            return text(
                403,
                &format!(
                    "msks: blocked by HTTP rule `{}`; the request was not forwarded.\n",
                    r.raw
                ),
            );
        }
        let entries = self.entries_of(&ctx.ws);
        match self.swap(ctx, &host, &entries, &mut parts).await {
            Ok(true) if ctx.sni.is_some() => {
                // The destination is the one the wire named, never a
                // Host header the guest chose.
                let auth = if port == 443 {
                    host.clone()
                } else {
                    format!("{host}:{port}")
                };
                if let Ok(v) = HeaderValue::from_str(&auth) {
                    parts.headers.insert(hyper::header::HOST, v);
                }
            }
            Ok(_) => {}
            Err(r) => return r,
        }
        let req = Request::from_parts(parts, body);
        match self.forward(ctx, conn, &host, req).await {
            Ok(r) => r.map(|b| b.boxed()),
            Err(e) => {
                tracing::debug!("interceptor upstream {host}: {e}");
                text(502, MSG_UPSTREAM)
            }
        }
    }

    // ---- the swap -------------------------------------------------------------

    fn announce(&self, event: &str, ws: &str, e: &Entry, host: &str) {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0);
        self.hub.publish(
            event,
            json!({"placeholder_id": e.id, "workspace_id": ws, "name": e.name, "host": host, "ts": ts}),
            Some(e.owner),
        );
    }

    async fn valid(&self, sentinel: &str) -> Result<bool, ()> {
        let (store, s) = (self.store.clone(), sentinel.to_string());
        match tokio::task::spawn_blocking(move || store.placeholder_valid(&s)).await {
            Ok(Ok(v)) => Ok(v),
            _ => Err(()),
        }
    }

    /// Replace sentinels in headers and query. `Ok(true)` when something was
    /// swapped; `Err` is the refusal to send back.
    async fn swap(
        &self,
        ctx: &Ctx,
        host: &str,
        entries: &[Entry],
        parts: &mut Parts,
    ) -> Result<bool, Response<Body>> {
        let query = parts.uri.query().unwrap_or("").to_string();
        let mut swapped = false;
        for e in entries {
            let needle = e.sentinel.as_bytes();
            let present = parts.headers.iter().any(|(k, v)| {
                contains(k.as_str().as_bytes(), needle) || contains(v.as_bytes(), needle)
            }) || contains(query.as_bytes(), needle);
            if !present {
                continue;
            }
            if !e.covers || !dest_covers(&e.dests, host) {
                self.announce("secret.sighting", &ctx.ws, e, host);
                continue;
            }
            match self.valid(&e.sentinel).await {
                Err(()) => return Err(text(502, MSG_UNAVAILABLE)),
                Ok(false) => continue,
                Ok(true) => {}
            }
            let Some(secret) = self.secrets.plain.read(&e.backend_ref) else {
                return Err(text(423, MSG_LOCKED));
            };
            let rep = secret.as_bytes();
            let mut new = hyper::HeaderMap::new();
            for (k, v) in parts.headers.iter() {
                let k2 = replace_bytes(k.as_str().as_bytes(), needle, rep)
                    .and_then(|b| HeaderName::from_bytes(&b).ok())
                    .unwrap_or_else(|| k.clone());
                let v2 = replace_bytes(v.as_bytes(), needle, rep)
                    .and_then(|b| HeaderValue::from_bytes(&b).ok())
                    .unwrap_or_else(|| v.clone());
                new.append(k2, v2);
            }
            parts.headers = new;
            if let Some(q) = replace_bytes(query.as_bytes(), needle, rep)
                && let Ok(q) = String::from_utf8(q)
            {
                let pq = format!("{}?{q}", parts.uri.path());
                let mut up = parts.uri.clone().into_parts();
                up.path_and_query = pq.parse().ok();
                if let Ok(u) = hyper::Uri::from_parts(up) {
                    parts.uri = u;
                }
            }
            swapped = true;
            self.announce("secret.swap", &ctx.ws, e, host);
        }
        Ok(swapped)
    }

    // ---- upstream -------------------------------------------------------------

    async fn forward(
        &self,
        ctx: &Ctx,
        conn: &Conn,
        host: &str,
        req: Request<Incoming>,
    ) -> io::Result<Response<Incoming>> {
        let key = format!("{host}:{}", ctx.dst.port());
        let mut slot = conn.up.lock().await;
        let reuse = matches!(&*slot, Some((k, s)) if *k == key && !s.is_closed());
        if !reuse {
            let addr = self.upstream_addr(host, ctx.dst);
            let tcp = tokio::time::timeout(Duration::from_secs(15), TcpStream::connect(addr))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect"))??;
            let sender = if ctx.sni.is_some() {
                let name = ServerName::try_from(host.to_string())
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
                let cfg = self.upstream.read().unwrap().clone();
                let t = TlsConnector::from(cfg).connect(name, tcp).await?;
                handshake(t).await?
            } else {
                handshake(tcp).await?
            };
            *slot = Some((key, sender));
        }
        let (_, sender) = slot.as_mut().expect("sender");
        sender.send_request(req).await.map_err(io::Error::other)
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

async fn handshake<S>(io: S) -> io::Result<hyper::client::conn::http1::SendRequest<Incoming>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io))
        .await
        .map_err(io::Error::other)?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok(sender)
}

#[cfg(test)]
mod tests {
    use super::*;
    use msks_net::consent::Fut;
    use msks_net::consent::QueryDecision;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn dests_match_exact_and_suffix() {
        let d = vec!["api.test".to_string(), ".corp.test".to_string()];
        assert!(dest_covers(&d, "API.test"));
        assert!(!dest_covers(&d, "x.api.test"));
        assert!(dest_covers(&d, "a.corp.test") && dest_covers(&d, "corp.test"));
        assert!(!dest_covers(&d, "evilcorp.test"));
    }

    #[test]
    fn http_rules_match_method_host_path_query() {
        let r = HttpRule::parse("POST api.test/repos/**?force").unwrap();
        assert!(r.matches("POST", "api.test", "/repos/a/b", "force=1"));
        assert!(!r.matches("GET", "api.test", "/repos/a/b", "force=1"));
        assert!(!r.matches("POST", "api.test", "/repos/a", "x=1"));
        let w = HttpRule::parse("*.cdn.test/a/*").unwrap();
        assert!(w.matches("GET", "x.cdn.test", "/a/b", ""));
        assert!(!w.matches("GET", "x.y.cdn.test", "/a/b", ""));
        assert!(!w.matches("GET", "x.cdn.test", "/a/b/c", ""));
        assert!(
            HttpRule::parse("**")
                .unwrap()
                .matches("PUT", "any.test", "/", "")
        );
    }

    #[test]
    fn replaces_every_occurrence() {
        assert_eq!(
            replace_bytes(b"a=S&b=S", b"S", b"xy").unwrap(),
            b"a=xy&b=xy".to_vec()
        );
        assert!(replace_bytes(b"abc", b"S", b"x").is_none());
    }

    #[test]
    fn sni_is_read_from_a_real_client_hello() {
        let cfg = client_config(&[]);
        let name = ServerName::try_from("Hello.Example.test").unwrap();
        let mut c = rustls::ClientConnection::new(cfg, name).unwrap();
        let mut out = Vec::new();
        c.write_tls(&mut out).unwrap();
        assert_eq!(parse_sni(&out).as_deref(), Some("hello.example.test"));
        assert!(parse_sni(b"GET / HTTP/1.1\r\n").is_none());
        assert!(parse_sni(&out[..10]).is_none());
    }

    #[test]
    fn allow_list_covers_names_and_addresses() {
        let p = EgressPolicy::new(
            "w",
            "static",
            &[
                "api.test:443".to_string(),
                "**.cdn.test".to_string(),
                "10.1.0.0/16".to_string(),
            ],
        );
        assert!(allowlisted(&p, "api.test", 443));
        assert!(!allowlisted(&p, "api.test", 80));
        assert!(!allowlisted(&p, "other.test", 443));
        assert!(allowlisted(&p, "10.1.2.3", 80));
        assert!(!allowlisted(&p, "10.2.2.3", 80));
    }

    struct Port(EgressPolicy);
    impl ConsentPort for Port {
        fn policy(&self, _: &str) -> EgressPolicy {
            self.0.clone()
        }
        fn classify(&self, _: &str, _: &str) -> Fut<QueryDecision> {
            Box::pin(async { QueryDecision::Record })
        }
        fn remembered(&self, _: &str, _: Option<&str>, _: u16) -> Option<Verdict> {
            None
        }
        fn hold(&self, _: &str, _: &str, _: u16) -> Fut<Verdict> {
            Box::pin(async { Verdict::Deny { ttl: 1.0 } })
        }
    }

    const SENT: &str = "mskssec1_testsentinel";

    fn setup(mode: &str, warm: bool) -> (Arc<Interceptor>, tempfile::TempDir) {
        let d = tempfile::tempdir().unwrap();
        let store = Store::open(&d.path().join("db")).unwrap();
        let hub = EventHub::new();
        let secrets = Arc::new(SecretState::new(3600));
        let ic = Interceptor::new(
            store.clone(),
            hub,
            Arc::new(Port(EgressPolicy::new("w", mode, &[]))),
            None,
            secrets.clone(),
            NetSettings::default(),
            d.path(),
        )
        .unwrap();
        store
            .create_placeholder(&msks_store::secrets::PlaceholderIn {
                owner_uid: Some(1),
                workspaces: &[],
                name: "tok",
                sentinel: SENT,
                dests: &["up.test".to_string()],
                backend_ref: "REF",
                expires_at: None,
            })
            .unwrap();
        if warm {
            secrets
                .plain
                .store([("REF".to_string(), "s3cret".to_string())]);
        }
        ic.entries.write().unwrap().insert(
            "w".into(),
            Arc::new(vec![Entry {
                id: 1,
                name: "tok".into(),
                sentinel: SENT.into(),
                backend_ref: "REF".into(),
                owner: 1,
                dests: vec!["up.test".into()],
                covers: true,
            }]),
        );
        (ic, d)
    }

    /// An upstream that records the request it gets and answers 200.
    async fn upstream() -> (SocketAddrV4, tokio::sync::oneshot::Receiver<String>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let SocketAddr::V4(a) = l.local_addr().unwrap() else {
            unreachable!()
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut b = vec![0u8; 4096];
            let n = s.read(&mut b).await.unwrap();
            let _ = tx.send(String::from_utf8_lossy(&b[..n]).into_owned());
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
        });
        (a, rx)
    }

    async fn through(ic: Arc<Interceptor>, dst: SocketAddrV4) -> String {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            ic.serve_conn("w".into(), s, dst).await;
        });
        let mut c = TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "GET /p?k={SENT} HTTP/1.1\r\nHost: up.test\r\nAuthorization: Bearer {SENT}\r\nConnection: close\r\n\r\n"
        );
        c.write_all(req.as_bytes()).await.unwrap();
        let mut out = String::new();
        let _ = c.read_to_string(&mut out).await;
        out
    }

    #[tokio::test]
    async fn plain_request_gets_the_secret_in_header_and_query() {
        let (ic, _d) = setup("allow", true);
        let (dst, rx) = upstream().await;
        let out = through(ic, dst).await;
        assert!(out.starts_with("HTTP/1.1 200"), "{out}");
        let seen = rx.await.unwrap();
        assert!(seen.contains("GET /p?k=s3cret "), "{seen}");
        assert!(seen.to_lowercase().contains("authorization: bearer s3cret"));
        assert!(!seen.contains(SENT));
    }

    #[tokio::test]
    async fn cold_cache_answers_423_and_forwards_nothing() {
        let (ic, _d) = setup("allow", false);
        let (dst, _rx) = upstream().await;
        let out = through(ic, dst).await;
        assert!(out.starts_with("HTTP/1.1 423"), "{out}");
        assert!(out.contains("locked"));
    }

    #[tokio::test]
    async fn gated_workspace_without_a_rule_gets_403() {
        let (ic, _d) = setup("static", true);
        let (dst, _rx) = upstream().await;
        let out = through(ic, dst).await;
        assert!(out.starts_with("HTTP/1.1 403"), "{out}");
        assert!(out.contains("consent denied"));
    }

    #[tokio::test]
    async fn https_probe_end_to_end() {
        let d = tempfile::tempdir().unwrap();
        let store = Store::open(&d.path().join("db")).unwrap();
        let secrets = Arc::new(SecretState::new(3600));
        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let probe_port = free.local_addr().unwrap().port();
        drop(free);
        let settings = NetSettings {
            probe_port,
            ..Default::default()
        };
        let ic = Interceptor::new(
            store.clone(),
            EventHub::new(),
            Arc::new(Port(EgressPolicy::new("w", "allow", &[]))),
            None,
            secrets.clone(),
            settings,
            d.path(),
        )
        .unwrap();
        store
            .create_placeholder(&msks_store::secrets::PlaceholderIn {
                owner_uid: Some(1),
                workspaces: &[],
                name: "probe",
                sentinel: SENT,
                dests: &[PROBE_HOST.to_string()],
                backend_ref: "PREF",
                expires_at: None,
            })
            .unwrap();
        secrets
            .plain
            .store([("PREF".to_string(), "bXNrczptc2tz".to_string())]);
        ic.entries.write().unwrap().insert(
            "w".into(),
            Arc::new(vec![Entry {
                id: 1,
                name: "probe".into(),
                sentinel: SENT.into(),
                backend_ref: "PREF".into(),
                owner: 1,
                dests: vec![PROBE_HOST.into()],
                covers: true,
            }]),
        );
        ic.start_probe().await;
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let ic2 = ic.clone();
        tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            ic2.serve_conn(
                "w".into(),
                s,
                SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 443),
            )
            .await;
        });
        let mut roots = rustls::RootCertStore::empty();
        roots.add_parsable_certificates(pem_chain(&ic.ca_pem()));
        let mut cc = rustls::ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cc.alpn_protocols = vec![b"http/1.1".to_vec()];
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut t = TlsConnector::from(Arc::new(cc))
            .connect(ServerName::try_from(PROBE_HOST).unwrap(), tcp)
            .await
            .unwrap();
        let req = format!(
            "GET / HTTP/1.1\r\nHost: {PROBE_HOST}\r\nAuthorization: Basic {SENT}\r\nConnection: close\r\n\r\n"
        );
        t.write_all(req.as_bytes()).await.unwrap();
        let mut out = String::new();
        let _ = t.read_to_string(&mut out).await;
        assert!(out.starts_with("HTTP/1.1 200"), "{out}");
        assert!(out.ends_with("ok"), "{out}");
    }
}
