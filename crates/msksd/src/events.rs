//! The event hub and the `/api/v1/events` websocket (original: `events.py`,
//! `server/api/events.py`). Frames are `{"event": ..., "data": ...}` JSON
//! text. A frame that names an owner reaches that uid's subscribers and the
//! unscoped ones (root and the daemon's uid); the rest broadcast. Each
//! subscriber has a bounded queue that drops its oldest frame when full.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::response::Response;
use serde_json::{Value, json};
use tokio::sync::Notify;

use crate::api::AppState;
use crate::auth::Caller;

const QUEUE_MAX: usize = 100;

struct Sub {
    viewer: Option<u32>,
    queue: Mutex<VecDeque<String>>,
    wake: Notify,
}

#[derive(Default)]
pub struct EventHub {
    subs: Mutex<Vec<Arc<Sub>>>,
}

/// A subscription; dropping it unsubscribes.
pub struct Subscription {
    hub: Arc<EventHub>,
    sub: Arc<Sub>,
}

impl EventHub {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// `viewer` is `None` for an unscoped (bypassing) caller.
    pub fn subscribe(self: &Arc<Self>, viewer: Option<u32>) -> Subscription {
        let sub = Arc::new(Sub {
            viewer,
            queue: Mutex::new(VecDeque::new()),
            wake: Notify::new(),
        });
        self.subs.lock().unwrap().push(sub.clone());
        Subscription {
            hub: self.clone(),
            sub,
        }
    }

    #[cfg(test)]
    pub fn subscriber_count(&self) -> usize {
        self.subs.lock().unwrap().len()
    }

    /// Deliver one frame; the journal line is the whole frame, written
    /// whether or not anyone listens.
    pub fn publish(&self, event: &str, data: Value, owner: Option<u32>) {
        let payload = json!({"event": event, "data": data}).to_string();
        tracing::info!("{payload}");
        for s in self.subs.lock().unwrap().iter() {
            if owner.is_none() || s.viewer.is_none() || s.viewer == owner {
                let mut q = s.queue.lock().unwrap();
                if q.len() >= QUEUE_MAX {
                    q.pop_front();
                }
                q.push_back(payload.clone());
                drop(q);
                s.wake.notify_one();
            }
        }
    }
}

impl Subscription {
    /// The next frame, waiting for one.
    pub async fn next(&self) -> String {
        loop {
            if let Some(p) = self.sub.queue.lock().unwrap().pop_front() {
                return p;
            }
            self.sub.wake.notified().await;
        }
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        self.hub
            .subs
            .lock()
            .unwrap()
            .retain(|s| !Arc::ptr_eq(s, &self.sub));
    }
}

/// `GET /api/v1/events`. A bad credential accepts bare and closes 4401,
/// the code clients key their refused handling on.
pub async fn events_ws(
    State(st): State<Arc<AppState>>,
    caller: Result<Caller, crate::api::ApiError>,
    ws: WebSocketUpgrade,
) -> Response {
    ws.on_upgrade(move |socket| async move {
        match caller {
            Ok(c) => serve(st, c, socket).await,
            Err(_) => close_with(socket, 4401, "unauthorized").await,
        }
    })
}

pub(crate) async fn close_with(mut socket: WebSocket, code: u16, reason: &str) {
    let reason: String = reason.chars().take(100).collect();
    let _ = socket
        .send(Message::Close(Some(CloseFrame {
            code,
            reason: reason.into(),
        })))
        .await;
}

async fn serve(st: Arc<AppState>, caller: Caller, mut socket: WebSocket) {
    let bypass = caller.0 == 0 || caller.0 == msks_store::daemon_uid();
    let sub = st.hub.subscribe((!bypass).then_some(caller.0));
    loop {
        tokio::select! {
            frame = sub.next() => {
                if socket.send(Message::Text(frame.into())).await.is_err() {
                    break;
                }
            }
            incoming = socket.recv() => match incoming {
                // Control frames from deciders arrive with phase 6; ignored now.
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                Some(Ok(_)) => {}
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn owner_scoping_and_drop_oldest() {
        let hub = EventHub::new();
        let all = hub.subscribe(None);
        let a = hub.subscribe(Some(1000));
        let b = hub.subscribe(Some(2000));
        hub.publish("x", json!({}), Some(1000));
        hub.publish("y", json!({}), None);
        assert!(all.next().await.contains("\"x\""));
        assert!(all.next().await.contains("\"y\""));
        assert!(a.next().await.contains("\"x\""));
        assert!(b.next().await.contains("\"y\""), "b never saw x");
        for i in 0..(QUEUE_MAX + 5) {
            hub.publish("n", json!({"i": i}), None);
        }
        let first = a.next().await;
        assert!(first.contains("\"i\":5}"), "oldest dropped: {first}");
        assert_eq!(hub.subscriber_count(), 3);
        drop(b);
        assert_eq!(hub.subscriber_count(), 2);
    }
}
