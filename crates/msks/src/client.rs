//! Minimal HTTP/1.1 JSON client over the daemon's unix socket or TLS.
//! Environment: `MSKSC_URL`, `MSKSC_TOKEN`, `MSKSC_CAFILE` (as the original).

use anyhow::{Context, Result, anyhow, bail};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request};
use hyper_util::rt::TokioIo;
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use serde_json::Value;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

pub struct Client {
    target: Target,
    token: Option<String>,
    cafile: Option<PathBuf>,
}

enum Target {
    Unix(PathBuf),
    Tcp { tls: bool, host: String, port: u16 },
}

/// Parse `unix:///path`, `unix:/path`, `https://host[:port]`, `http://host[:port]`.
fn parse_url(url: &str) -> Result<Target> {
    if let Some(p) = url
        .strip_prefix("unix://")
        .or_else(|| url.strip_prefix("unix:"))
    {
        return Ok(Target::Unix(PathBuf::from(p)));
    }
    let (tls, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        bail!("unsupported URL {url:?}: use unix:///path, https://host:port or http://host:port");
    };
    let rest = rest.trim_end_matches('/');
    let (host, port) = match rest.rsplit_once(':') {
        Some((h, p)) if !h.ends_with(']') || h.starts_with('[') => (
            h.trim_matches(['[', ']']).to_string(),
            p.parse().context("bad port in URL")?,
        ),
        _ => (rest.to_string(), if tls { 443 } else { 80 }),
    };
    Ok(Target::Tcp { tls, host, port })
}

fn default_socket() -> PathBuf {
    let base = std::env::var("XDG_RUNTIME_DIR")
        .unwrap_or_else(|_| format!("/run/user/{}", unsafe { libc_uid() }));
    PathBuf::from(base).join("msks/msksd.sock")
}

unsafe fn libc_uid() -> u32 {
    unsafe extern "C" {
        fn getuid() -> u32;
    }
    unsafe { getuid() }
}

impl Client {
    pub fn from_env() -> Result<Client> {
        let target = match std::env::var("MSKSC_URL") {
            Ok(u) if !u.is_empty() => parse_url(&u)?,
            _ => Target::Unix(default_socket()),
        };
        Ok(Client {
            target,
            token: std::env::var("MSKSC_TOKEN").ok().filter(|t| !t.is_empty()),
            cafile: std::env::var("MSKSC_CAFILE")
                .ok()
                .filter(|t| !t.is_empty())
                .map(PathBuf::from),
        })
    }

    /// Opens the transport: unix socket, plain TCP or TLS.
    async fn connect(&self) -> Result<(Box<dyn Io>, String)> {
        match &self.target {
            Target::Unix(p) => {
                let s = tokio::net::UnixStream::connect(p)
                    .await
                    .with_context(|| format!("connecting to {}", p.display()))?;
                Ok((Box::new(s), "localhost".into()))
            }
            Target::Tcp { tls, host, port } => {
                let s = tokio::net::TcpStream::connect((host.as_str(), *port))
                    .await
                    .with_context(|| format!("connecting to {host}:{port}"))?;
                if !*tls {
                    return Ok((Box::new(s), host.clone()));
                }
                let mut roots = rustls::RootCertStore::empty();
                match &self.cafile {
                    Some(f) => {
                        for c in CertificateDer::pem_file_iter(f)
                            .with_context(|| format!("reading {}", f.display()))?
                        {
                            roots.add(c?)?;
                        }
                    }
                    None => roots.extend(webpki_roots_fallback()),
                }
                #[allow(deprecated)]
                let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
                    rustls::crypto::ring::default_provider(),
                ))
                .with_safe_default_protocol_versions()?
                .with_root_certificates(roots)
                .with_no_client_auth();
                let name =
                    ServerName::try_from(host.clone()).map_err(|e| anyhow!("bad host: {e}"))?;
                let s = tokio_rustls::TlsConnector::from(Arc::new(cfg))
                    .connect(name, s)
                    .await?;
                Ok((Box::new(s), host.clone()))
            }
        }
    }

    /// Returns (status, JSON body or Null).
    pub async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<(u16, Value)> {
        let (io, host) = self.connect().await?;
        self.exchange(io, &host, method, path, body).await
    }

    /// Opens a websocket on `path` (the handshake carries the bearer
    /// token like every other request). A refusal before the upgrade
    /// returns its status and detail as the error.
    pub async fn websocket(
        &self,
        path: &str,
    ) -> Result<tokio_tungstenite::WebSocketStream<TokioIo<hyper::upgrade::Upgraded>>> {
        let (io, host) = self.connect().await?;
        let (mut send, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await?;
        tokio::spawn(async move {
            let _ = conn.with_upgrades().await;
        });
        let mut rb = Request::builder()
            .method(Method::GET)
            .uri(path)
            .header("host", host)
            .header("connection", "Upgrade")
            .header("upgrade", "websocket")
            .header("sec-websocket-version", "13")
            .header(
                "sec-websocket-key",
                tokio_tungstenite::tungstenite::handshake::client::generate_key(),
            );
        if let Some(t) = &self.token {
            rb = rb.header("authorization", format!("Bearer {t}"));
        }
        let resp = send.send_request(rb.body(Full::new(Bytes::new()))?).await?;
        if resp.status().as_u16() != 101 {
            let status = resp.status().as_u16();
            let body = resp.into_body().collect().await?.to_bytes();
            bail!("{status}: {}", String::from_utf8_lossy(&body));
        }
        let up = hyper::upgrade::on(resp).await?;
        Ok(tokio_tungstenite::WebSocketStream::from_raw_socket(
            TokioIo::new(up),
            tokio_tungstenite::tungstenite::protocol::Role::Client,
            None,
        )
        .await)
    }

    /// GET `path` and stream the body into `out`; returns the bytes written.
    pub async fn download<W>(&self, path: &str, out: &mut W) -> Result<u64>
    where
        W: tokio::io::AsyncWrite + Unpin,
    {
        use tokio::io::AsyncWriteExt;
        let (io, host) = self.connect().await?;
        let (mut send, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let mut rb = Request::builder()
            .method(Method::GET)
            .uri(path)
            .header("host", host);
        if let Some(t) = &self.token {
            rb = rb.header("authorization", format!("Bearer {t}"));
        }
        let resp = send.send_request(rb.body(Full::new(Bytes::new()))?).await?;
        let status = resp.status().as_u16();
        let mut body = resp.into_body();
        if status >= 400 {
            let b = body.collect().await?.to_bytes();
            let v: Value = serde_json::from_slice(&b).unwrap_or(Value::Null);
            bail!("{status}: {}", v["detail"].as_str().unwrap_or("no detail"));
        }
        let mut n = 0u64;
        while let Some(frame) = body.frame().await {
            if let Ok(d) = frame?.into_data() {
                out.write_all(&d).await?;
                n += d.len() as u64;
            }
        }
        out.flush().await?;
        Ok(n)
    }

    /// PUT a file of `len` bytes as the request body (streamed, never held in
    /// memory); returns (status, JSON body).
    pub async fn upload(
        &self,
        path: &str,
        file: tokio::fs::File,
        len: u64,
    ) -> Result<(u16, Value)> {
        use futures_util::stream;
        use http_body_util::StreamBody;
        use hyper::body::Frame;
        use tokio::io::AsyncReadExt;
        let (io, host) = self.connect().await?;
        let (mut send, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let mut rb = Request::builder()
            .method(Method::PUT)
            .uri(path)
            .header("host", host)
            .header("content-type", "application/octet-stream")
            .header("content-length", len);
        if let Some(t) = &self.token {
            rb = rb.header("authorization", format!("Bearer {t}"));
        }
        let chunks = stream::unfold(file, |mut f| async move {
            let mut buf = vec![0u8; 256 * 1024];
            match f.read(&mut buf).await {
                Ok(0) => None,
                Ok(n) => {
                    buf.truncate(n);
                    Some((Ok::<_, std::io::Error>(Frame::data(Bytes::from(buf))), f))
                }
                Err(e) => Some((Err(e), f)),
            }
        });
        let resp = send.send_request(rb.body(StreamBody::new(chunks))?).await?;
        let status = resp.status().as_u16();
        let bytes = resp.into_body().collect().await?.to_bytes();
        let v = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        Ok((status, v))
    }

    async fn exchange<S>(
        &self,
        io: S,
        host: &str,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<(u16, Value)>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (mut send, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let mut rb = Request::builder()
            .method(method)
            .uri(path)
            .header("host", host);
        if let Some(t) = &self.token {
            rb = rb.header("authorization", format!("Bearer {t}"));
        }
        let data = match body {
            Some(v) => {
                rb = rb.header("content-type", "application/json");
                Bytes::from(serde_json::to_vec(&v)?)
            }
            None => Bytes::new(),
        };
        let resp = send.send_request(rb.body(Full::new(data))?).await?;
        let status = resp.status().as_u16();
        let bytes = resp.into_body().collect().await?.to_bytes();
        let v = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap_or(Value::Null)
        };
        Ok((status, v))
    }
}

/// Without `MSKSC_CAFILE` there is no system trust store loader in this build.
fn webpki_roots_fallback() -> Vec<rustls::pki_types::TrustAnchor<'static>> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        assert!(
            matches!(parse_url("unix:///a/b.sock").unwrap(), Target::Unix(p) if *p == *"/a/b.sock")
        );
        assert!(matches!(
            parse_url("https://h:8660").unwrap(),
            Target::Tcp {
                tls: true,
                port: 8660,
                ..
            }
        ));
        assert!(matches!(
            parse_url("http://h").unwrap(),
            Target::Tcp {
                tls: false,
                port: 80,
                ..
            }
        ));
        assert!(parse_url("ftp://x").is_err());
    }
}
