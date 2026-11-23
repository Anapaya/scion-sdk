// Copyright 2026 Anapaya Systems
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! A SCION UDP socket that drops a datagram if it cannot send it.

use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use scion_quic::socket::{BoxedSocketError, GenericScionUdpSocket};
use sciparse::address::ip_socket_addr::ScionSocketIpAddr;

/// The minimum time between two logs of a send error.
///
/// If the underlay fails, each datagram gives the same error. The interval prevents one log line
/// for each dropped datagram. quinn uses the same rule (see `IO_ERROR_LOG_INTERVAL`).
const SEND_ERROR_LOG_INTERVAL: Duration = Duration::from_secs(60);

/// A [`GenericScionUdpSocket`] that drops a datagram if the inner socket fails to send it.
///
/// The cause of a send error is often temporary, or applies to one destination only. Examples are
/// an interface that goes down and up again, or a failed path lookup. Thus, a send error is a lost
/// datagram and not a fatal error. The protocol on top of the socket sends the data again, or finds
/// a dead peer with its own timers. quinn uses the same rule (see `log_sendmsg_error` of
/// quinn-udp).
///
/// The socket logs a send error at most once per [`SEND_ERROR_LOG_INTERVAL`]. The socket returns
/// receive errors to the caller.
pub(crate) struct SendErrorTolerantSocket {
    inner: Arc<dyn GenericScionUdpSocket>,
    /// The time of the last logged send error, or `None` if the socket has not logged an error.
    last_logged_error: Mutex<Option<Instant>>,
}

impl SendErrorTolerantSocket {
    /// Wraps `inner`.
    pub(crate) fn new(inner: Arc<dyn GenericScionUdpSocket>) -> Self {
        Self {
            inner,
            last_logged_error: Mutex::new(None),
        }
    }

    /// Logs `err` at most once per [`SEND_ERROR_LOG_INTERVAL`].
    fn log_send_error_throttled(&self, err: &BoxedSocketError, destination: ScionSocketIpAddr) {
        let now = Instant::now();
        let mut last = self.last_logged_error.lock().expect("lock poisoned");
        let should_log =
            last.is_none_or(|t| now.saturating_duration_since(t) > SEND_ERROR_LOG_INTERVAL);
        if should_log {
            *last = Some(now);
            tracing::warn!(
                error = ?err,
                ?destination,
                "underlay send error; dropping packet (logged at most once per {}s)",
                SEND_ERROR_LOG_INTERVAL.as_secs(),
            );
        }
    }
}

#[async_trait::async_trait]
impl GenericScionUdpSocket for SendErrorTolerantSocket {
    async fn send_to(
        &self,
        payload: &[u8],
        destination: ScionSocketIpAddr,
    ) -> Result<(), BoxedSocketError> {
        if let Err(e) = self.inner.send_to(payload, destination).await {
            self.log_send_error_throttled(&e, destination);
        }
        Ok(())
    }

    async fn recv_from(
        &self,
        buf: &mut [u8],
    ) -> Result<(usize, ScionSocketIpAddr), BoxedSocketError> {
        self.inner.recv_from(buf).await
    }

    fn local_addr(&self) -> ScionSocketIpAddr {
        self.inner.local_addr()
    }
}
