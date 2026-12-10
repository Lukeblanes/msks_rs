//! The forward websocket (original: `server/api/forward.py`): raw bytes
//! between the client and one guest TCP port, the pipe ssh's ProxyCommand
//! rides. One websocket is one guest TCP connection. Close codes as the
//! original: 4401 bad credential, 4404 no such workspace, 4400 bad port,
//! 4501 no NIC or dial failure.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, State};
use axum::response::Response;
use serde_json::json;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

use crate::api::{ApiError, AppState, workspace_or_404};
use crate::auth::Caller;
use crate::events::close_with;

/// Which side ended a pump.
#[derive(Debug, PartialEq, Eq)]
pub enum Ended {
    Stream,
    Socket,
    Cancelled,
}

/// Raw bytes both ways until either side ends or `cancel` fires.
/// Backpressure is websocket/TCP flow control: nothing is queued.
pub async fn pump<S>(socket: &mut WebSocket, stream: S, cancel: &CancellationToken) -> Ended
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut rd, mut wr) = tokio::io::split(stream);
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        tokio::select! {
            _ = cancel.cancelled() => return Ended::Cancelled,
            msg = socket.recv() => match msg {
                Some(Ok(Message::Binary(b))) => {
                    if wr.write_all(&b).await.is_err() { return Ended::Stream; }
                }
                Some(Ok(Message::Text(t))) => {
                    if wr.write_all(t.as_bytes()).await.is_err() { return Ended::Stream; }
                }
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => return Ended::Socket,
                Some(Ok(_)) => {}
            },
            n = rd.read(&mut buf) => match n {
                Ok(0) | Err(_) => return Ended::Stream,
                Ok(n) => {
                    if socket.send(Message::Binary(buf[..n].to_vec().into())).await.is_err() {
                        return Ended::Socket;
                    }
                }
            },
        }
    }
}

pub async fn forward_ws(
    State(st): State<Arc<AppState>>,
    caller: Result<Caller, ApiError>,
    Path((reference, port)): Path<(String, String)>,
    ws: WebSocketUpgrade,
) -> Response {
    ws.on_upgrade(move |mut socket| async move {
        let Ok(caller) = caller else {
            return close_with(socket, 4401, "unauthorized").await;
        };
        let Ok(w) = workspace_or_404(&st, reference, caller.viewer()).await else {
            return close_with(socket, 4404, "no such workspace").await;
        };
        let port: u16 = match port.parse::<i64>() {
            Ok(p) if (1..=65535).contains(&p) => p as u16,
            Ok(p) => return close_with(socket, 4400, &format!("port={p} out of range")).await,
            Err(_) => {
                return close_with(
                    socket,
                    4400,
                    &format!("port must be an integer, got {port:?}"),
                )
                .await;
            }
        };
        if !w.egress {
            let why = format!("workspace {} has no NIC (created without egress)", w.id);
            return close_with(socket, 4501, &why).await;
        }
        let Some(net) = st.driver.net() else {
            return close_with(socket, 4501, "network manager is disabled").await;
        };
        let wait = Duration::from_secs_f64(st.vmm.forward_wait_timeout_s.max(0.0));
        let (stream, cancel) = match net.forward_stream(&w.id, port, wait).await {
            Ok(x) => x,
            Err(e) => return close_with(socket, 4501, &e.to_string()).await,
        };
        let frame = json!({"id": w.id, "port": port});
        st.hub
            .publish("forward.opened", frame.clone(), Some(w.owner_uid));
        let ended = pump(&mut socket, stream, &cancel).await;
        st.hub.publish("forward.closed", frame, Some(w.owner_uid));
        if ended != Ended::Socket {
            close_with(socket, 1000, "").await;
        }
    })
}

/// `GET /api/v1/workspaces/{id}/console`: the guest's serial console as a
/// byte stream (original: `server/api/console.py`). Closing the websocket
/// ends one session; the workspace keeps running. Close codes: 4401, 4404,
/// 4501 (console unreachable). The 4502 stall watchdog is deferred.
pub async fn console_ws(
    State(st): State<Arc<AppState>>,
    caller: Result<Caller, ApiError>,
    Path(reference): Path<String>,
    ws: WebSocketUpgrade,
) -> Response {
    ws.on_upgrade(move |mut socket| async move {
        let Ok(caller) = caller else {
            return close_with(socket, 4401, "unauthorized").await;
        };
        let Ok(w) = workspace_or_404(&st, reference, caller.viewer()).await else {
            return close_with(socket, 4404, "no such workspace").await;
        };
        let stream = match st.driver.console(&w.id).await {
            Ok(s) => s,
            Err(e) => return close_with(socket, 4501, &e.to_string()).await,
        };
        let ended = pump(&mut socket, stream, &CancellationToken::new()).await;
        if ended == Ended::Stream {
            close_with(socket, 1000, "").await;
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::get;
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message as M;

    /// The websocket pump against a real TCP echo peer, through a real
    /// axum upgrade; also the cancellation path (a torn-down tap).
    #[tokio::test]
    async fn pump_echoes_and_honours_cancel() {
        let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = echo.accept().await.unwrap();
                tokio::spawn(async move {
                    let (mut r, mut w) = s.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
        let cancel = CancellationToken::new();
        let c2 = cancel.clone();
        let app = axum::Router::new().route(
            "/f",
            get(move |ws: WebSocketUpgrade| {
                let c = c2.clone();
                async move {
                    ws.on_upgrade(move |mut sock| async move {
                        let s = tokio::net::TcpStream::connect(echo_addr).await.unwrap();
                        let ended = pump(&mut sock, s, &c).await;
                        if ended == Ended::Cancelled {
                            close_with(sock, 4502, "torn down").await;
                        }
                    })
                }
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/f"))
            .await
            .unwrap();
        let big = vec![7u8; 200_000];
        ws.send(M::Binary(big.clone().into())).await.unwrap();
        let mut got = 0usize;
        while got < big.len() {
            match ws.next().await.unwrap().unwrap() {
                M::Binary(b) => {
                    assert!(b.iter().all(|x| *x == 7));
                    got += b.len();
                }
                other => panic!("{other:?}"),
            }
        }
        cancel.cancel();
        match ws.next().await {
            Some(Ok(M::Close(Some(f)))) => assert_eq!(u16::from(f.code), 4502),
            other => panic!("{other:?}"),
        }
    }
}
