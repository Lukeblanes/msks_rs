//! Client for cloud-hypervisor's REST API over a unix socket
//! (original: `msks.microvm.chapi`). One request per connection.

use msks_core::{MicrovmError, Result};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

pub const API_ROOT: &str = "/api/v1";

pub struct CloudHypervisorApi {
    socket: PathBuf,
    timeout: Duration,
}

impl CloudHypervisorApi {
    pub fn new(socket: &Path, timeout_s: f64) -> Self {
        Self {
            socket: socket.to_path_buf(),
            timeout: Duration::from_secs_f64(timeout_s),
        }
    }

    /// `PUT vm.create`: install the full VM configuration.
    pub async fn create(&self, config: &Value) -> Result<()> {
        self.request("PUT", "vm.create", Some(config))
            .await
            .map(|_| ())
    }

    /// `PUT vm.boot`.
    pub async fn boot(&self) -> Result<()> {
        self.request("PUT", "vm.boot", None).await.map(|_| ())
    }

    /// `GET vm.info`.
    pub async fn info(&self) -> Result<Value> {
        let v = self.request("GET", "vm.info", None).await?;
        Ok(v.unwrap_or(Value::Null))
    }

    /// Press the guest's power button (clean shutdown; `vm.shutdown` is hard).
    pub async fn power_button(&self) -> Result<()> {
        self.request("PUT", "vm.power-button", None)
            .await
            .map(|_| ())
    }

    async fn request(
        &self,
        method: &str,
        route: &str,
        body: Option<&Value>,
    ) -> Result<Option<Value>> {
        let path = format!("{API_ROOT}/{route}");
        match tokio::time::timeout(self.timeout, self.exchange(method, &path, body)).await {
            Ok(r) => r,
            Err(_) => Err(MicrovmError::failed(format!(
                "cloud-hypervisor API unreachable at {path}: timed out"
            ))),
        }
    }

    async fn exchange(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Option<Value>> {
        let unreachable = |e: std::io::Error| {
            MicrovmError::failed(format!("cloud-hypervisor API unreachable at {path}: {e}"))
        };
        let mut s = UnixStream::connect(&self.socket)
            .await
            .map_err(unreachable)?;
        let payload = body.map(|b| b.to_string()).unwrap_or_default();
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: cloud-hypervisor\r\nConnection: close\r\nAccept: application/json\r\n"
        );
        if body.is_some() {
            req.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                payload.len()
            ));
        }
        req.push_str("\r\n");
        req.push_str(&payload);
        s.write_all(req.as_bytes()).await.map_err(unreachable)?;
        // The real server keeps the connection open after replying, so
        // read the head, then exactly Content-Length body bytes (none for
        // 204/1xx); only a reply with neither is read to EOF.
        let mut raw = Vec::new();
        let mut tmp = [0u8; 4096];
        let want = loop {
            if let Some(w) = response_len(&raw) {
                break Some(w);
            }
            let n = s.read(&mut tmp).await.map_err(unreachable)?;
            if n == 0 {
                break None;
            }
            raw.extend_from_slice(&tmp[..n]);
        };
        if let Some(total) = want {
            while raw.len() < total {
                let n = s.read(&mut tmp).await.map_err(unreachable)?;
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&tmp[..n]);
            }
        }
        parse_response(path, &raw)
    }
}

/// Total length (head + body) of the response in `raw` once its head is
/// complete and the length is known; `None` if more head is needed or the
/// body runs to EOF.
fn response_len(raw: &[u8]) -> Option<usize> {
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&raw[..split]).to_ascii_lowercase();
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    if status == 204 || status == 304 || (100..200).contains(&status) {
        return Some(split + 4);
    }
    head.lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .and_then(|v| v.trim().parse::<usize>().ok())
        .map(|n| split + 4 + n)
}

/// Parse an HTTP/1.1 response.
pub fn parse_response(path: &str, raw: &[u8]) -> Result<Option<Value>> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| {
            MicrovmError::failed(format!("cloud-hypervisor {path}: malformed response"))
        })?;
    let head = String::from_utf8_lossy(&raw[..split]);
    let body = &raw[split + 4..];
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| MicrovmError::failed(format!("cloud-hypervisor {path}: bad status line")))?;
    if status >= 400 {
        return Err(MicrovmError::Api {
            path: path.to_string(),
            status,
            detail: String::from_utf8_lossy(body).trim().to_string(),
        });
    }
    if status == 200 && !body.is_empty() {
        return serde_json::from_slice(body)
            .map(Some)
            .map_err(|e| MicrovmError::failed(format!("cloud-hypervisor {path}: bad JSON: {e}")));
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ok_with_body_parses_json() {
        let r = parse_response(
            "/p",
            b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\n{\"state\":\"Run\"}",
        )
        .unwrap();
        assert_eq!(r.unwrap()["state"], "Run");
    }

    #[test]
    fn no_content_is_none() {
        assert!(
            parse_response("/p", b"HTTP/1.1 204 No Content\r\n\r\n")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn error_status_carries_detail() {
        let e = parse_response("/p", b"HTTP/1.1 500 X\r\n\r\nboom").unwrap_err();
        match e {
            MicrovmError::Api { status, detail, .. } => {
                assert_eq!(status, 500);
                assert_eq!(detail, "boom");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn garbage_is_an_error() {
        assert!(parse_response("/p", b"nope").is_err());
    }
}
