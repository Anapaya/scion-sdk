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
//! The server of the SNAPtun protocol.
//!
//! As the underlying protocol is symmetric (both peers can act as
//! initiator/responders that establish a session), technically, there is no
//! server. The term "server" here just refers to and endpoint that manages
//! multiple peers.

use std::{
    collections::{HashMap, VecDeque, hash_map::Entry},
    net::SocketAddr,
    ops::Range,
    sync::Arc,
    time::{Instant, SystemTime},
};

use scion_sdk_buffer_pool::{BufferPool, PacketBuf};
use wgx_proto::{
    RecvAction, StaticKeypair, TunnelConfig, TunnelState,
    handshake::peer_identity,
    queued::{QueuedTunnel, Transmit},
    rate_limiter::{RateLimiter, Verdict},
    timers::REKEY_TIMEOUT,
    wire::{Message, parse},
};
pub use wgx_proto::{
    queued::{HEADROOM, PendingBudget, TAILROOM},
    rate_limiter::{BuildError, MAX_LIMIT},
};
use x25519_dalek::{PublicKey, StaticSecret};

/// The maximum number of payloads that a tunnel keeps while it waits for a
/// session.
///
/// A tunnel keeps payloads only after its client confirmed a session, mostly
/// while a handshake runs after the session expired. A handshake takes about
/// one round trip.
pub const MAX_PENDING_PAYLOADS: usize = 32;

/// The [SnapTunServer] manages one tunnel per remote socket address.
///
/// The main structural difference between WireGuard (R) and snaptun-ng is that
/// there is a one-to-one relation between a remote socket address (of the
/// initiator) and a tunnel. The [SnapTunServer] manages that relation.
///
/// ## Socket address and identity
///
/// The remote socket address is the address of an endhost, so the server binds
/// the tunnel to that address and to the static identity that established it.
/// Only that identity keeps the address. A peer that spoofs the address of
/// another endhost can therefore neither take the address over nor tear the
/// tunnel down.
///
/// ## Handshake response
///
/// The handshake response of the server carries the socket address of the
/// client, as the server observes it. The client takes this address as its
/// local address.
///
/// ## Confirmation
///
/// A handshake alone does not prove that the client receives at the address of
/// the tunnel, for example if the sender spoofs the address. The first data
/// message of the client proves it and confirms the tunnel.
///
/// An unconfirmed tunnel keeps no payload, and the server drops each payload
/// for it with [`ServerError::Unconfirmed`]. If the client does not confirm
/// within [`REKEY_TIMEOUT`] after the last handshake response,
/// [`SnapTunServer::update_timers`] removes the tunnel.
///
/// A tunnel for a spoofed address therefore holds no budget, and it holds its
/// memory and its address for only a few seconds.
///
/// ## Payloads without a session
///
/// A tunnel can send only after the client confirms the session with its first
/// message. A confirmed tunnel without a session keeps up to
/// [`MAX_PENDING_PAYLOADS`] payloads, and [`SnapTunServer::poll_transmit`]
/// gives them out when the session exists.
///
/// A [`PendingBudget`] limits the bytes that all tunnels keep together.
///
/// ## Load
///
/// A [`RateLimiter`] examines every handshake before a tunnel does. When a limit
/// of the rate limiter applies, the server answers a handshake with a cookie
/// reply, and the client repeats the handshake with the cookie.
///
/// ## Scaling
///
/// The main methods [SnapTunServer::handle_incoming],
/// [SnapTunServer::handle_outgoing], and [SnapTunServer::update_timers] all
/// require an exclusive reference to the internal state. The reason is that
/// processing both, incoming and outgoing packets requires access to the
/// session state.
///
/// One simple way to achieve load distribution across different cores/threads
/// is to shard over multiple [SnapTunServer]-instances based on a hash of the
/// remote socket address. Each instance has its own [`RateLimiter`]. Thus N
/// instances accept N times the handshake limit before they ask for cookies.
/// Divide the handshake limit by the number of instances.
///
/// ## Future improvements
///
/// * Separate incoming and outgoing code paths and optimistically lock the session state.
///
/// ## How to use
///
/// The [SnapTunServer] is i/o-free; i.e. it only manages state. It works in
/// the buffer of the caller. After a call, the result names the bytes of the
/// buffer to send or to forward. [`SnapTunServer::poll_transmit`] gives out all
/// other messages for the peers. The following is a pseudo-code like
/// description of the simplest i/o-layer integration:
///
/// ```text
/// let mut server = SnapTunServer::new(/*...*/)?;
/// loop {
///   select {
///     (buf, from) = network_socket.recv() => {
///       match server.handle_incoming(Instant::now(), from, buf) {
///         Ok(IncomingAction::Reply { len }) => network_socket.send(from, &buf[..len]),
///         Ok(IncomingAction::Forward { packet, .. }) => dispatch(&buf[packet]),
///         _ => {}
///       }
///     }
///     (packet, to) = tunnel_queue.recv() => {
///       let buf = PacketBuf::copy_with_room(&pool, HEADROOM, &packet, TAILROOM)?;
///       let _ = server.handle_outgoing(Instant::now(), to, buf);
///     }
///     _ = tick(250ms) => server.update_timers(Instant::now()),
///   }
///   while let Some((to, message)) = server.poll_transmit() {
///     network_socket.send(to, &message);
///   }
/// }
/// ```
pub struct SnapTunServer<T: SnapTunAuthorization> {
    static_keypair: StaticKeypair,
    active_tunnels: HashMap<SocketAddr, ActiveTunnel>,
    rate_limiter: RateLimiter,
    authz: Arc<T>,
    /// The pool for the copies of the handshake initiations and the keepalives.
    pool: BufferPool,
    pending_budget: PendingBudget,
    /// The messages that wait for [`SnapTunServer::poll_transmit`].
    transmit: VecDeque<(SocketAddr, PacketBuf)>,
    /// The wall clock at `instant_at_start`.
    wall_clock_at_start: SystemTime,
    /// The monotonic clock at the start of the server.
    instant_at_start: Instant,
}

struct ActiveTunnel {
    peer_static: PublicKey,
    tunnel: QueuedTunnel,
    /// True after the first data message of the client. The message proves
    /// that the client receives at the address of the tunnel.
    confirmed: bool,
}

/// What the caller does with the buffer after [`SnapTunServer::handle_incoming`].
#[derive(Debug)]
#[non_exhaustive]
pub enum IncomingAction<S> {
    /// The message needs no action, for example a keepalive.
    Nothing,
    /// The first `len` bytes of the buffer hold a message for the sender, for
    /// example a handshake response or a cookie reply.
    Reply {
        /// The length of the message, in bytes.
        len: usize,
    },
    /// The buffer holds the SCION packet that the tunnel carried.
    Forward {
        /// The session data of the identity of the tunnel.
        session_data: Arc<S>,
        /// The bytes of the buffer that hold the SCION packet.
        packet: Range<usize>,
    },
}

/// The error of a method of [`SnapTunServer`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ServerError {
    /// The server holds no tunnel for the remote socket address.
    #[error("no tunnel for the remote socket address")]
    NoTunnel,
    /// The authorization layer does not authorize the identity of the peer.
    #[error("the identity of the peer is not authorized")]
    Unauthorized,
    /// The tunnel holds no session and has no room for the payload: it already
    /// keeps [`MAX_PENDING_PAYLOADS`] payloads, or the [`PendingBudget`] of the
    /// server is full. The server drops the payload.
    #[error("the tunnel has no room for the payload")]
    QueueFull,
    /// The client of the tunnel did not confirm a session yet, so the tunnel
    /// keeps no payload. The server drops the payload.
    #[error("the client of the tunnel did not confirm a session yet")]
    Unconfirmed,
    /// The rate limiter drops the handshake. The handshake holds a valid
    /// cookie, but its source sent too many handshakes while the server is
    /// under load.
    #[error("the rate limiter drops the handshake")]
    RateLimited,
    /// A message other than a handshake initiation arrived from an address
    /// without a tunnel.
    #[error("unexpected message from an address without a tunnel")]
    UnexpectedMessage,
    /// The WireGuard protocol rejected the message.
    #[error("protocol error: {0}")]
    Protocol(#[from] wgx_proto::Error),
    /// An internal error of the server.
    #[error("internal error of the server")]
    Internal,
}

impl<T: SnapTunAuthorization> SnapTunServer<T> {
    /// Creates a new [SnapTunServer] instance.
    ///
    /// `handshake_limit` is the global limit of the [`RateLimiter`]: after this
    /// number of handshakes in one second, each handshake must carry a cookie.
    /// The server copies each handshake initiation and each keepalive that it
    /// gives to the caller into a buffer from `pool`. `pending_budget` limits the bytes that all
    /// tunnels keep while they wait for a session. Several servers can share
    /// one budget.
    ///
    /// The server reads the wall clock only here. It derives the timestamp of
    /// each handshake initiation from this reading and from the monotonic
    /// clock, so a wall clock that is wrong now stays wrong for the life of the
    /// server.
    ///
    /// # Errors
    ///
    /// Returns an error if [`RateLimiter::new`] does not accept
    /// `handshake_limit`, or if the operating system provides no random
    /// numbers.
    pub fn new(
        static_private: StaticSecret,
        handshake_limit: u64,
        authz: Arc<T>,
        pool: BufferPool,
        pending_budget: PendingBudget,
        now: Instant,
    ) -> Result<Self, BuildError> {
        let static_keypair = StaticKeypair::new(static_private);
        let rate_limiter = RateLimiter::new(static_keypair.public(), handshake_limit, now)?;
        Ok(Self {
            static_keypair,
            active_tunnels: Default::default(),
            rate_limiter,
            authz,
            pool,
            pending_budget,
            transmit: VecDeque::new(),
            wall_clock_at_start: SystemTime::now(),
            instant_at_start: now,
        })
    }

    /// Returns the number of tunnels that the server holds.
    pub fn active_tunnel_count(&self) -> usize {
        self.active_tunnels.len()
    }

    /// Handles a message that arrived from the remote socket address `from`.
    ///
    /// `buf` holds exactly the message. The method decrypts in place, and it
    /// writes an answer for the peer into the start of the same buffer.
    ///
    /// The method resolves the tunnel by `from` before it reads the kind of the
    /// message, and it authorizes the identity of that tunnel. It reads and
    /// authorizes the identity that a handshake initiation carries only for an
    /// address that holds no tunnel yet. An address that holds a tunnel
    /// therefore stays with the identity of that tunnel. The method adds a
    /// tunnel for a new address only after the full handshake succeeds.
    #[tracing::instrument(level = "debug", skip_all, fields(remote = %from))]
    pub fn handle_incoming(
        &mut self,
        now: Instant,
        from: SocketAddr,
        buf: &mut [u8],
    ) -> Result<IncomingAction<T::SessionData>, ServerError> {
        match self.rate_limiter.verify(now, from, buf)? {
            Verdict::Accept => {}
            Verdict::CookieReply { len } => {
                tracing::debug!("a limit applies, answering with a cookie reply");
                return Ok(IncomingAction::Reply {
                    len: usize::from(len),
                });
            }
            Verdict::Drop => {
                tracing::debug!("the rate limiter drops the handshake");
                return Err(ServerError::RateLimited);
            }
            verdict => {
                tracing::error!(?verdict, "unknown verdict of the rate limiter");
                return Err(ServerError::Internal);
            }
        }

        match self.active_tunnels.entry(from) {
            Entry::Occupied(mut occupied) => {
                let active = occupied.get_mut();
                // TODO(dsd): At the moment, this keeps a tunnel alive even
                // though the processing might fail, but gives the authorization
                // layer a chance to block incoming packets in case an identity
                // is unauthorized.
                //
                // Will fix later.
                let Some(session_data) =
                    self.authz.is_authorized(now, active.peer_static.as_bytes())
                else {
                    tracing::debug!(peer_static = ?active.peer_static, "rejected packet from unauthorized peer");
                    return Err(ServerError::Unauthorized);
                };
                let action = active.tunnel.recv_from_net(now, buf);
                if matches!(action, Ok(RecvAction::Data { .. })) {
                    active.confirmed = true;
                }
                drain(&self.pool, &mut self.transmit, from, &mut active.tunnel);
                Self::incoming_action(action?, session_data)
            }
            Entry::Vacant(vacant) => {
                let Ok(Message::HandshakeInit(init)) = parse(buf) else {
                    tracing::debug!("received unexpected packet kind for new entry");
                    return Err(ServerError::UnexpectedMessage);
                };
                let identity = peer_identity(&self.static_keypair, init)?;
                let Some(session_data) =
                    self.authz.is_authorized(now, &identity.peer_static_public)
                else {
                    tracing::debug!("rejected handshake from unauthorized peer");
                    return Err(ServerError::Unauthorized);
                };

                let peer_static = PublicKey::from(identity.peer_static_public);
                let wall_clock =
                    self.wall_clock_at_start + now.saturating_duration_since(self.instant_at_start);
                let mut tunnel = TunnelState::new(
                    TunnelConfig {
                        static_keypair: self.static_keypair.clone(),
                        peer_static_public: peer_static,
                        preshared_key: None,
                        peer_sockaddr: Some(from),
                        index: 0,
                        persistent_keepalive: None,
                    },
                    now,
                    wall_clock,
                );
                let action = tunnel.recv_from_net(now, buf)?;
                tracing::debug!("accepted new handshake, inserting tunnel");
                // XXX: A valid handshake does not prove that the initiator receives packets at
                // `from`. A sender that spoofs `from` and has a valid handshake initiation, for
                // example a captured one or one made with its own authorized key, can bind `from`
                // for `REKEY_TIMEOUT`, and again after each removal of the tunnel. See
                // https://github.com/Anapaya/scion/issues/32334.
                vacant.insert(ActiveTunnel {
                    peer_static,
                    tunnel: QueuedTunnel::new(
                        tunnel,
                        MAX_PENDING_PAYLOADS,
                        self.pending_budget.clone(),
                    ),
                    confirmed: false,
                });
                Self::incoming_action(action, session_data)
            }
        }
    }

    /// Converts the result of a tunnel into the action for the caller.
    fn incoming_action(
        action: RecvAction,
        session_data: Arc<T::SessionData>,
    ) -> Result<IncomingAction<T::SessionData>, ServerError> {
        match action {
            RecvAction::Nothing | RecvAction::Data { len: 0, .. } => Ok(IncomingAction::Nothing),
            RecvAction::Data { offset, len } => {
                let start = usize::from(offset);
                Ok(IncomingAction::Forward {
                    session_data,
                    packet: start..start + usize::from(len),
                })
            }
            RecvAction::Send { len } => {
                Ok(IncomingAction::Reply {
                    len: usize::from(len),
                })
            }
            _ => {
                tracing::error!(
                    ?action,
                    "unknown result of the tunnel for an incoming message"
                );
                Err(ServerError::Internal)
            }
        }
    }

    /// Encrypts the payload in `buf` for the tunnel of the remote socket
    /// address `to`, or the tunnel keeps the payload until it has a session.
    /// Returns the session data of the identity of the tunnel.
    ///
    /// The packet in `buf` is the payload. The buffer must have at least
    /// [`HEADROOM`] bytes of headroom and [`TAILROOM`] bytes of tailroom, as
    /// [`PacketBuf::copy_with_room`] gives them. The method checks the
    /// authorization of the identity of the tunnel again. After an error, the
    /// server drops the payload.
    ///
    /// [`SnapTunServer::poll_transmit`] gives out the data message, and a
    /// handshake initiation if the tunnel starts a handshake. A tunnel starts a
    /// handshake also if it returns [`ServerError::QueueFull`].
    ///
    /// If the client of the tunnel did not confirm a session yet, the method
    /// returns [`ServerError::Unconfirmed`] and starts no handshake.
    #[tracing::instrument(level = "debug", skip_all, fields(remote = %to))]
    pub fn handle_outgoing(
        &mut self,
        now: Instant,
        to: SocketAddr,
        buf: PacketBuf,
    ) -> Result<Arc<T::SessionData>, ServerError> {
        let Some(active) = self.active_tunnels.get_mut(&to) else {
            tracing::debug!("no tunnel for outgoing packet");
            return Err(ServerError::NoTunnel);
        };
        let Some(session_data) = self.authz.is_authorized(now, active.peer_static.as_bytes())
        else {
            tracing::debug!(peer_static = ?active.peer_static, "dropping outgoing packet for unauthorized peer");
            return Err(ServerError::Unauthorized);
        };
        if !active.confirmed {
            tracing::debug!("dropping outgoing packet, the client did not confirm a session yet");
            return Err(ServerError::Unconfirmed);
        }

        let result = active.tunnel.send(now, buf);
        drain(&self.pool, &mut self.transmit, to, &mut active.tunnel);
        match result {
            Ok(()) => Ok(session_data),
            Err(wgx_proto::Error::QueueFull) => {
                tracing::debug!("dropping outgoing packet, the tunnel has no room for it");
                Err(ServerError::QueueFull)
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Returns the next message for a peer: a data message, a handshake
    /// initiation, or a keepalive. Send it to the returned remote socket
    /// address.
    ///
    /// Call this after each call of [`SnapTunServer::handle_incoming`],
    /// [`SnapTunServer::handle_outgoing`] and [`SnapTunServer::update_timers`],
    /// also after an error, until it returns `None`.
    pub fn poll_transmit(&mut self) -> Option<(SocketAddr, PacketBuf)> {
        self.transmit.pop_front()
    }

    /// Updates the timers of all tunnels. [`SnapTunServer::poll_transmit`]
    /// then gives out each keepalive and each handshake initiation that a
    /// tunnel asks for.
    ///
    /// The call removes each expired tunnel, and each tunnel that its client
    /// did not confirm in time. It keeps the tunnel of an unauthorized
    /// identity.
    ///
    /// Callers are expected to invoke this periodically, at a period shorter
    /// than [`REKEY_TIMEOUT`].
    pub fn update_timers(&mut self, now: Instant) {
        let pool = &self.pool;
        let transmit = &mut self.transmit;
        self.active_tunnels.retain(|remote, active| {
            // Remove a tunnel whose client did not confirm it within `REKEY_TIMEOUT` after the
            // last response. A WireGuard initiator waits that long for a response, so a client
            // that receives at the address confirms within that time.
            let since_response = active.tunnel.state().time_since_last_response(now);
            if !active.confirmed && since_response.is_some_and(|elapsed| elapsed >= REKEY_TIMEOUT) {
                tracing::debug!(remote_sockaddr=?remote, "removing a tunnel that its client did not confirm");
                return false;
            }

            match active.tunnel.update_timers(now) {
                Ok(()) | Err(wgx_proto::Error::ConnectionExpired) => {}
                Err(e) => tracing::error!(err=?e, remote_sockaddr=?remote, "error when updating timers on tunnel"),
            }
            drain(pool, transmit, *remote, &mut active.tunnel);

            !active.tunnel.state().is_expired()
        });
    }
}

/// Moves each message of `tunnel` for the peer at `remote` into `transmit`.
/// Copies a handshake initiation or a keepalive into a buffer from `pool`.
fn drain(
    pool: &BufferPool,
    transmit: &mut VecDeque<(SocketAddr, PacketBuf)>,
    remote: SocketAddr,
    tunnel: &mut QueuedTunnel,
) {
    while let Some(message) = tunnel.poll_transmit() {
        let message = match message {
            Transmit::Data(message) => message,
            Transmit::Control(bytes) => {
                match pool.get_copy(bytes) {
                    Ok(copy) => PacketBuf::new(copy),
                    Err(_) => {
                        tracing::debug!(
                            len = bytes.len(),
                            "dropping a handshake initiation or a keepalive, the buffer is too small"
                        );
                        continue;
                    }
                }
            }
            _ => {
                tracing::error!("dropping an unknown message of the tunnel");
                continue;
            }
        };
        transmit.push_back((remote, message));
    }
}

/// Authorization layer for the snaptun server.
pub trait SnapTunAuthorization: Send + Sync {
    /// Immutable session data that downstream dataplane consumers may read.
    type SessionData: Clone + Send + Sync + 'static;

    /// Returns the current session data iff the peer is allowed to send traffic.
    fn is_authorized(&self, now: Instant, identity: &[u8; 32]) -> Option<Arc<Self::SessionData>>;
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        net::SocketAddr,
        sync::{Arc, Mutex},
        time::{Duration, Instant},
    };

    use ana_gotatun::{
        noise::{Tunn, TunnResult, rate_limiter::RateLimiter as GotatunRateLimiter},
        packet::{Packet, WgKind},
    };
    use blake2::{
        Blake2s256, Blake2sMac, Digest,
        digest::{FixedOutput, KeyInit, Update, consts::U16},
    };
    use scion_sdk_buffer_pool::{BufferPool, PacketBuf};
    use wgx_proto::{
        rate_limiter::{COOKIE_LIMIT, SOURCE_LIMIT},
        timers::{REJECT_AFTER_TIME, REKEY_TIMEOUT},
    };
    use x25519_dalek::{PublicKey, StaticSecret};

    use super::{
        BuildError, HEADROOM, IncomingAction, PendingBudget, ServerError, SnapTunAuthorization,
        SnapTunServer, TAILROOM,
    };

    const SERVER_ADDR: &str = "10.0.0.1:5001";
    const CLIENT_ADDR: &str = "192.168.1.1:1234";
    const HANDSHAKE_LIMIT: u64 = 100;
    const POOL_BUF_SIZE: usize = 4096;
    /// The smallest global limit that the rate limiter takes.
    const LOW_LIMIT: u64 = SOURCE_LIMIT as u64 + 1;

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct SessionData {
        name: &'static str,
    }

    #[derive(Default)]
    struct MutableAuthz {
        sessions: Mutex<HashMap<[u8; 32], Arc<SessionData>>>,
    }

    impl MutableAuthz {
        fn authorize(&self, identity: &PublicKey, name: &'static str) {
            self.sessions
                .lock()
                .unwrap()
                .insert(*identity.as_bytes(), Arc::new(SessionData { name }));
        }

        fn revoke(&self, identity: &PublicKey) {
            self.sessions.lock().unwrap().remove(identity.as_bytes());
        }
    }

    impl SnapTunAuthorization for MutableAuthz {
        type SessionData = SessionData;

        fn is_authorized(&self, _now: Instant, ident: &[u8; 32]) -> Option<Arc<SessionData>> {
            self.sessions.lock().unwrap().get(ident).cloned()
        }
    }

    /// A client that uses `ana-gotatun`.
    struct Client {
        tunn: Tunn,
        identity: PublicKey,
    }

    impl Client {
        fn new(seed: u8, server_public: PublicKey) -> Self {
            let static_private = StaticSecret::from([seed; 32]);
            let identity = PublicKey::from(&static_private);
            let rate_limiter = Arc::new(GotatunRateLimiter::new(&identity, u64::MAX));
            Self {
                tunn: Tunn::new(
                    static_private,
                    server_public,
                    None,
                    None,
                    0,
                    rate_limiter,
                    SERVER_ADDR.parse().unwrap(),
                ),
                identity,
            }
        }

        /// Sends `payload`. Returns the message for the server, if the tunnel
        /// sends one now. Without a session, the message is a handshake
        /// initiation, and the tunnel queues the payload.
        fn send(&mut self, payload: &[u8]) -> Option<Vec<u8>> {
            self.tunn
                .handle_outgoing_packet(Packet::copy_from(payload))
                .map(wire_bytes)
        }

        /// Starts a handshake, also while a session exists.
        fn initiate(&mut self) -> Vec<u8> {
            let init = self
                .tunn
                .format_handshake_initiation(true)
                .expect("the client starts a handshake");
            init.into_bytes().to_vec()
        }

        /// Takes a message of the server. Returns the payload that it carried,
        /// if any, and the messages for the server.
        fn recv(&mut self, message: &[u8]) -> (Option<Vec<u8>>, Vec<Vec<u8>>) {
            let wg = Packet::copy_from(message)
                .try_into_wg()
                .expect("the server sends WireGuard messages");
            let mut replies = Vec::new();
            let mut payload = None;
            match self.tunn.handle_incoming_packet(wg) {
                TunnResult::Done => {}
                TunnResult::WriteToNetwork(reply) => replies.push(wire_bytes(reply)),
                TunnResult::WriteToTunnel(packet) => payload = Some(packet.to_vec()),
                TunnResult::Err(err) => panic!("the client rejected the message: {err:?}"),
            }
            replies.extend(self.tunn.get_queued_packets().map(wire_bytes));
            (payload, replies)
        }
    }

    fn wire_bytes(message: WgKind) -> Vec<u8> {
        match message {
            WgKind::HandshakeInit(p) => p.into_bytes().to_vec(),
            WgKind::HandshakeResp(p) => p.into_bytes().to_vec(),
            WgKind::CookieReply(p) => p.into_bytes().to_vec(),
            WgKind::Data(p) => p.into_bytes().to_vec(),
        }
    }

    /// A server, the buffers for it, and the time of the test.
    struct Harness {
        server: SnapTunServer<MutableAuthz>,
        authz: Arc<MutableAuthz>,
        pool: BufferPool,
        server_public: PublicKey,
        now: Instant,
    }

    impl Harness {
        fn new() -> Self {
            Self::with_limit(HANDSHAKE_LIMIT).expect("the handshake limit is valid")
        }

        fn with_limit(handshake_limit: u64) -> Result<Self, BuildError> {
            Self::build(handshake_limit, PendingBudget::new(usize::MAX))
        }

        fn with_budget(max_bytes: usize) -> Self {
            Self::build(HANDSHAKE_LIMIT, PendingBudget::new(max_bytes))
                .expect("the handshake limit is valid")
        }

        fn build(handshake_limit: u64, pending_budget: PendingBudget) -> Result<Self, BuildError> {
            let static_server = StaticSecret::from([2u8; 32]);
            let server_public = PublicKey::from(&static_server);
            let authz = Arc::new(MutableAuthz::default());
            let now = Instant::now();
            let pool = BufferPool::new(POOL_BUF_SIZE, 16);
            Ok(Self {
                server: SnapTunServer::new(
                    static_server,
                    handshake_limit,
                    authz.clone(),
                    pool.clone(),
                    pending_budget,
                    now,
                )?,
                authz,
                pool,
                server_public,
                now,
            })
        }

        /// Returns a client that the server authorizes under `name`.
        fn authorized_client(&self, seed: u8, name: &'static str) -> Client {
            let client = Client::new(seed, self.server_public);
            self.authz.authorize(&client.identity, name);
            client
        }

        /// Gives `message` from `from` to the server. Returns the action and
        /// the forwarded packet or the reply, or else the bytes of the buffer
        /// after the call.
        fn incoming(
            &mut self,
            from: SocketAddr,
            message: &[u8],
        ) -> (Result<IncomingAction<SessionData>, ServerError>, Vec<u8>) {
            let mut buf = message.to_vec();
            let action = self.server.handle_incoming(self.now, from, &mut buf);
            let bytes = match &action {
                Ok(IncomingAction::Forward { packet, .. }) => buf[packet.clone()].to_vec(),
                Ok(IncomingAction::Reply { len }) => buf[..*len].to_vec(),
                _ => buf,
            };
            (action, bytes)
        }

        /// Sends one handshake for each of `count` identities that the
        /// server does not authorize, each from its own IPv4 address. The rate
        /// limiter counts each handshake, and the server rejects it.
        fn load(&mut self, count: u8) {
            for seed in 0..count {
                let mut client = Client::new(100 + seed, self.server_public);
                let init = client.send(&[seed]).expect("expected handshake init");
                let from = SocketAddr::from(([10, 1, 0, seed], 1234));
                let (action, _) = self.incoming(from, &init);
                assert!(
                    matches!(action, Err(ServerError::Unauthorized)),
                    "expected an unauthorized handshake, got {action:?}"
                );
            }
        }

        /// Gives `payload` for `to` to the server. Returns the result and the
        /// message that the server then gives out, if any.
        fn outgoing(
            &mut self,
            to: SocketAddr,
            payload: &[u8],
        ) -> (Result<Arc<SessionData>, ServerError>, Vec<u8>) {
            let buf = PacketBuf::copy_with_room(&self.pool, HEADROOM, payload, TAILROOM).unwrap();
            let action = self.server.handle_outgoing(self.now, to, buf);
            let mut messages = self.transmitted();
            assert!(
                messages.len() <= 1,
                "expected at most one message, got {messages:?}"
            );
            let message = match messages.pop() {
                Some((dest, message)) => {
                    assert_eq!(dest, to);
                    message
                }
                None => Vec::new(),
            };
            (action, message)
        }

        /// Returns the messages that the server gives out, with their remote
        /// socket address.
        fn transmitted(&mut self) -> Vec<(SocketAddr, Vec<u8>)> {
            std::iter::from_fn(|| self.server.poll_transmit())
                .map(|(to, message)| (to, message.to_vec()))
                .collect()
        }

        /// Returns the one handshake initiation that the server gives out for `to`. The method
        /// drops the messages for other remote socket addresses.
        fn initiation(&mut self, to: SocketAddr) -> Vec<u8> {
            let mut messages: Vec<_> = self
                .transmitted()
                .into_iter()
                .filter_map(|(dest, message)| (dest == to).then_some(message))
                .collect();
            assert_eq!(
                messages.len(),
                1,
                "expected one handshake initiation, got {messages:?}"
            );

            let init = messages.pop().unwrap();
            assert_eq!(init.len(), 148, "expected a handshake initiation");
            init
        }

        /// Runs the handshake of `client` from `from`. Returns the messages
        /// that the client sends after the handshake.
        fn establish(
            &mut self,
            client: &mut Client,
            from: SocketAddr,
            payload: &[u8],
        ) -> Vec<Vec<u8>> {
            let init = client.send(payload).expect("expected handshake init");
            let (action, response) = self.incoming(from, &init);
            assert!(
                matches!(action, Ok(IncomingAction::Reply { .. })),
                "expected a handshake response, got {action:?}"
            );
            assert_eq!(
                response.len(),
                112,
                "the response carries the address of the client"
            );
            let (payload, replies) = client.recv(&response);
            assert_eq!(payload, None);
            replies
        }

        /// Runs a handshake that `client` starts on its tunnel at `from`.
        /// Returns the messages that the client sends after the handshake.
        fn rehandshake(&mut self, client: &mut Client, from: SocketAddr) -> Vec<Vec<u8>> {
            let (action, response) = self.incoming(from, &client.initiate());
            assert!(
                matches!(action, Ok(IncomingAction::Reply { .. })),
                "expected a handshake response, got {action:?}"
            );
            let (payload, replies) = client.recv(&response);
            assert_eq!(payload, None);
            replies
        }

        /// Lets the sessions of all tunnels expire. The tunnels stay.
        fn expire_sessions(&mut self) {
            self.now += REJECT_AFTER_TIME + Duration::from_secs(1);
            self.server.update_timers(self.now);
            assert_eq!(self.transmitted(), vec![], "the server sends nothing");
        }

        /// Runs the handshake of `client` from `from`, and delivers the first
        /// message of the client, which carries `payload`.
        fn connect(&mut self, client: &mut Client, from: SocketAddr, payload: &[u8]) {
            let replies = self.establish(client, from, payload);
            let mut forwarded = false;
            for reply in replies {
                match self.incoming(from, &reply) {
                    (Ok(IncomingAction::Forward { .. }), packet) => {
                        assert_eq!(packet, payload);
                        forwarded = true;
                    }
                    (Ok(IncomingAction::Nothing), _) => {}
                    (action, _) => panic!("unexpected action: {action:?}"),
                }
            }
            assert!(forwarded, "the first payload of the client must arrive");
        }
    }

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn connect_with_multiple_clients() {
        let mut harness = Harness::new();
        let addr0 = addr("192.168.1.1:1234");
        let addr1 = addr("192.168.1.2:4321");
        let mut client0 = harness.authorized_client(0, "first");
        let mut client1 = harness.authorized_client(1, "second");

        harness.connect(&mut client0, addr0, b"TEST0");
        assert_eq!(client0.tunn.get_initiator_remote_sockaddr(), Some(addr0));
        harness.connect(&mut client1, addr1, b"TEST1");
        assert_eq!(client1.tunn.get_initiator_remote_sockaddr(), Some(addr1));

        // Server to client 1.
        let (action, message) = harness.outgoing(addr1, b"TO1");
        let Ok(session_data) = action else {
            panic!("expected an encrypted packet, got {action:?}");
        };
        assert_eq!(session_data.name, "second");
        assert_eq!(client1.recv(&message).0.as_deref(), Some(&b"TO1"[..]));

        // Client 0 to server.
        let data = client0.send(b"FROM0").expect("a data message");
        let (action, packet) = harness.incoming(addr0, &data);
        let Ok(IncomingAction::Forward { session_data, .. }) = action else {
            panic!("expected a forwarded packet, got {action:?}");
        };
        assert_eq!(session_data.name, "first");
        assert_eq!(packet, b"FROM0");
    }

    #[test]
    fn a_later_packet_gets_the_current_session_data() {
        let mut harness = Harness::new();
        let from = addr(CLIENT_ADDR);
        let mut client = harness.authorized_client(0, "original");
        harness.connect(&mut client, from, b"TEST");

        harness.authz.authorize(&client.identity, "refreshed");

        let data = client.send(b"LATER").expect("a data message");
        let (action, _) = harness.incoming(from, &data);
        let Ok(IncomingAction::Forward { session_data, .. }) = action else {
            panic!("expected a forwarded packet, got {action:?}");
        };
        assert_eq!(session_data.name, "refreshed");

        let (action, _) = harness.outgoing(from, b"BACK");
        let Ok(session_data) = action else {
            panic!("expected an encrypted packet, got {action:?}");
        };
        assert_eq!(session_data.name, "refreshed");
    }

    #[test]
    fn outgoing_without_a_tunnel_fails() {
        let mut harness = Harness::new();
        let (action, _) = harness.outgoing(addr(CLIENT_ADDR), b"TEST");
        assert!(matches!(action, Err(ServerError::NoTunnel)));
    }

    #[test]
    fn a_message_other_than_an_initiation_makes_no_tunnel() {
        let mut harness = Harness::new();
        let mut data = vec![0u8; 48];
        data[0] = 4;
        let (action, _) = harness.incoming(addr(CLIENT_ADDR), &data);
        assert!(matches!(action, Err(ServerError::UnexpectedMessage)));
        assert!(harness.server.active_tunnels.is_empty());
    }

    #[test]
    fn a_handshake_of_an_unauthorized_identity_gets_no_answer() {
        let mut harness = Harness::new();
        let mut client = Client::new(0, harness.server_public);
        let init = client.send(b"TEST").expect("expected handshake init");
        let (action, _) = harness.incoming(addr(CLIENT_ADDR), &init);
        assert!(matches!(action, Err(ServerError::Unauthorized)));
        assert!(harness.server.active_tunnels.is_empty());
    }

    #[test]
    fn a_handshake_limit_that_the_rate_limiter_does_not_take_is_an_error() {
        assert!(matches!(
            Harness::with_limit(u64::from(SOURCE_LIMIT)),
            Err(BuildError::InvalidLimit(_))
        ));
    }

    /// After `handshake_limit` handshakes in one second, the server answers each handshake with
    /// a cookie reply. One second later, it takes handshakes without a cookie again, also when no
    /// tunnel exists.
    #[test]
    fn the_server_demands_cookies_after_the_handshake_limit_for_one_second() {
        let mut harness = Harness::with_limit(LOW_LIMIT).unwrap();
        harness.load(LOW_LIMIT as u8);
        assert!(harness.server.active_tunnels.is_empty());

        let mut client = Client::new(0, harness.server_public);
        let init = client.send(b"TEST").expect("expected handshake init");
        let (action, reply) = harness.incoming(addr(CLIENT_ADDR), &init);
        assert!(matches!(action, Ok(IncomingAction::Reply { .. })));
        assert_eq!(reply.len(), 64, "the reply is a cookie reply");

        harness.now += Duration::from_millis(1_100);
        let init = Client::new(1, harness.server_public)
            .send(b"TEST")
            .expect("expected handshake init");
        assert!(
            matches!(
                harness.incoming(addr(CLIENT_ADDR), &init).0,
                Err(ServerError::Unauthorized)
            ),
            "after one second the server must stop demanding cookies"
        );
    }

    /// A client that uses `ana-gotatun` reads the cookie reply of a server under load, and
    /// completes the handshake with the cookie.
    #[test]
    fn a_client_completes_the_handshake_after_a_cookie_reply() {
        let mut harness = Harness::with_limit(LOW_LIMIT).unwrap();
        harness.load(LOW_LIMIT as u8);
        let from = addr(CLIENT_ADDR);
        let mut client = harness.authorized_client(0, "first");

        let init = client.send(b"TEST").expect("expected handshake init");
        let (action, reply) = harness.incoming(from, &init);
        assert!(matches!(action, Ok(IncomingAction::Reply { .. })));
        assert_eq!(reply.len(), 64, "the reply is a cookie reply");
        assert_eq!(client.recv(&reply), (None, vec![]));
        assert!(harness.server.active_tunnels.is_empty());

        let init = client.initiate();
        let (action, response) = harness.incoming(from, &init);
        assert!(
            matches!(action, Ok(IncomingAction::Reply { .. })),
            "the handshake with the cookie passes, got {action:?}"
        );
        assert_eq!(response.len(), 112);
        let (_, replies) = client.recv(&response);
        assert!(!replies.is_empty());
        assert!(harness.server.active_tunnels.contains_key(&from));
    }

    /// While the server is under load, it drops a handshake with a valid cookie from a source
    /// that already sent the maximum number of such handshakes in this second.
    #[test]
    fn the_server_drops_too_many_handshakes_with_a_cookie_under_load() {
        let mut harness = Harness::with_limit(LOW_LIMIT).unwrap();
        harness.load(LOW_LIMIT as u8);
        let from = addr(CLIENT_ADDR);
        let mut client = Client::new(0, harness.server_public);

        let init = client.send(b"TEST").expect("expected handshake init");
        let (_, reply) = harness.incoming(from, &init);
        assert_eq!(reply.len(), 64, "the reply is a cookie reply");
        assert_eq!(client.recv(&reply), (None, vec![]));

        for _ in 0..COOKIE_LIMIT {
            let (action, _) = harness.incoming(from, &client.initiate());
            assert!(
                matches!(action, Err(ServerError::Unauthorized)),
                "a handshake with the cookie passes the rate limiter, got {action:?}"
            );
        }
        let (action, _) = harness.incoming(from, &client.initiate());
        assert!(
            matches!(action, Err(ServerError::RateLimited)),
            "expected a drop of the rate limiter, got {action:?}"
        );
    }

    #[test]
    fn an_initiation_with_a_wrong_mac1_gets_no_answer() {
        let mut harness = Harness::new();
        let mut client = harness.authorized_client(0, "first");
        let mut init = client.send(b"TEST").expect("expected handshake init");
        let mac1 = init.len() - 32;
        init[mac1] ^= 1;

        let (action, _) = harness.incoming(addr(CLIENT_ADDR), &init);
        assert!(matches!(
            action,
            Err(ServerError::Protocol(wgx_proto::Error::InvalidMac))
        ));
        assert!(harness.server.active_tunnels.is_empty());
    }

    #[test]
    fn a_replayed_initiation_is_rejected() {
        let mut harness = Harness::new();
        let from = addr(CLIENT_ADDR);
        let mut client = harness.authorized_client(0, "first");

        let init = client.send(b"TEST").expect("expected handshake init");
        let (action, response) = harness.incoming(from, &init);
        assert!(matches!(action, Ok(IncomingAction::Reply { .. })));
        for reply in client.recv(&response).1 {
            let _ = harness.incoming(from, &reply);
        }

        let (action, _) = harness.incoming(from, &init);
        assert!(matches!(
            action,
            Err(ServerError::Protocol(
                wgx_proto::Error::WrongTai64nTimestamp
            ))
        ));

        // The session of the first handshake still works.
        let data = client.send(b"STILL").expect("a data message");
        let (action, packet) = harness.incoming(from, &data);
        assert!(matches!(action, Ok(IncomingAction::Forward { .. })));
        assert_eq!(packet, b"STILL");
    }

    #[test]
    fn data_continues_after_a_rekey_of_the_client() {
        let mut harness = Harness::new();
        let from = addr(CLIENT_ADDR);
        let mut client = harness.authorized_client(0, "first");
        harness.connect(&mut client, from, b"TEST");

        let init = client.initiate();
        let (action, response) = harness.incoming(from, &init);
        assert!(matches!(action, Ok(IncomingAction::Reply { .. })));
        let (_, replies) = client.recv(&response);
        for reply in replies {
            let (action, _) = harness.incoming(from, &reply);
            assert!(action.is_ok(), "the server takes the keepalive: {action:?}");
        }

        let data = client.send(b"NEW SESSION").expect("a data message");
        let (action, packet) = harness.incoming(from, &data);
        assert!(matches!(action, Ok(IncomingAction::Forward { .. })));
        assert_eq!(packet, b"NEW SESSION");

        let (action, message) = harness.outgoing(from, b"BACK");
        assert!(
            action.is_ok(),
            "expected an encrypted packet, got {action:?}"
        );
        assert_eq!(client.recv(&message).0.as_deref(), Some(&b"BACK"[..]));
    }

    #[test]
    fn a_tunnel_without_traffic_expires() {
        let mut harness = Harness::new();
        let from = addr(CLIENT_ADDR);
        let mut client = harness.authorized_client(0, "first");
        harness.connect(&mut client, from, b"TEST");

        harness.now += REJECT_AFTER_TIME * 3 + Duration::from_secs(1);
        harness.server.update_timers(harness.now);
        assert!(harness.server.active_tunnels.is_empty());
    }

    #[test]
    fn update_timers_repeats_the_initiation_of_the_server() {
        let mut harness = Harness::new();
        let from = addr(CLIENT_ADDR);
        let mut client = harness.authorized_client(0, "first");
        harness.connect(&mut client, from, b"TEST");
        harness.expire_sessions();

        let (action, init) = harness.outgoing(from, b"KEPT");
        assert!(action.is_ok(), "expected a kept payload, got {action:?}");
        assert_eq!(init.len(), 148, "expected a handshake initiation");

        harness.now += REKEY_TIMEOUT + Duration::from_secs(1);
        harness.server.update_timers(harness.now);
        let repeated = harness.initiation(from);
        assert_ne!(repeated, init);
    }

    /// After the session expired, the server keeps a payload while it waits for the first message
    /// of the client on a new session. If the client does not confirm the session within
    /// `REKEY_TIMEOUT`, the server starts a handshake. A client that uses `ana-gotatun` answers
    /// with the response that carries the address of the server.
    #[test]
    fn the_server_starts_a_handshake_if_the_client_does_not_confirm() {
        let mut harness = Harness::new();
        let from = addr(CLIENT_ADDR);
        let mut client = harness.authorized_client(0, "first");
        harness.connect(&mut client, from, b"TEST");
        harness.expire_sessions();

        // The keepalive of the client gets lost, so the server holds no current session.
        let _ = harness.rehandshake(&mut client, from);
        let (action, message) = harness.outgoing(from, b"KEPT");
        assert!(action.is_ok(), "expected a kept payload, got {action:?}");
        assert!(message.is_empty(), "the server waits for the client");

        harness.now += REKEY_TIMEOUT;
        harness.server.update_timers(harness.now);
        let init = harness.initiation(from);
        let (_, replies) = client.recv(&init);
        let response = replies.first().expect("the client responds");
        assert_eq!(response.len(), 112);
        let (action, keepalive) = harness.incoming(from, response);
        assert!(matches!(action, Ok(IncomingAction::Reply { .. })));
        assert_eq!(client.recv(&keepalive).0.as_deref(), Some(&b""[..]));

        let (to, kept) = harness
            .server
            .poll_transmit()
            .expect("the kept payload goes out with the session");
        assert_eq!(to, from);
        assert_eq!(client.recv(&kept).0.as_deref(), Some(&b"KEPT"[..]));

        let (action, message) = harness.outgoing(from, b"AFTER");
        assert!(
            action.is_ok(),
            "expected an encrypted packet, got {action:?}"
        );
        assert_eq!(client.recv(&message).0.as_deref(), Some(&b"AFTER"[..]));
    }

    /// After the session expired, if the confirmations of the client for each handshake of the
    /// client get lost, a handshake of the server delivers the kept payload.
    #[test]
    fn kept_payloads_go_out_after_lost_handshake_messages() {
        let mut harness = Harness::new();
        let from = addr(CLIENT_ADDR);
        let mut client = harness.authorized_client(0, "first");
        harness.connect(&mut client, from, b"TEST");
        harness.expire_sessions();

        // The response of the server gets lost.
        let (action, _) = harness.incoming(from, &client.initiate());
        assert!(matches!(action, Ok(IncomingAction::Reply { .. })));
        let (action, _) = harness.outgoing(from, b"KEPT");
        assert!(action.is_ok(), "expected a kept payload, got {action:?}");

        // The client repeats its initiation. Its messages after the response get lost.
        let _ = harness.rehandshake(&mut client, from);

        harness.now += REKEY_TIMEOUT;
        harness.server.update_timers(harness.now);
        let init = harness.initiation(from);
        let (_, replies) = client.recv(&init);
        let response = replies.first().expect("the client responds");
        let (action, keepalive) = harness.incoming(from, response);
        assert!(matches!(action, Ok(IncomingAction::Reply { .. })));
        assert_eq!(client.recv(&keepalive).0.as_deref(), Some(&b""[..]));

        let (to, kept) = harness
            .server
            .poll_transmit()
            .expect("the kept payload goes out with the session");
        assert_eq!(to, from);
        assert_eq!(client.recv(&kept).0.as_deref(), Some(&b"KEPT"[..]));
    }

    /// The budget of the server limits the payloads of all tunnels. A tunnel without room for the
    /// payload still starts a handshake.
    #[test]
    fn a_full_budget_drops_the_payload_but_starts_the_handshake() {
        let mut harness = Harness::with_budget(POOL_BUF_SIZE);
        let first_addr = addr("192.168.1.1:1234");
        let second_addr = addr("192.168.1.2:1234");
        let mut first = harness.authorized_client(0, "first");
        let mut second = harness.authorized_client(1, "second");
        harness.connect(&mut first, first_addr, b"TEST");
        harness.connect(&mut second, second_addr, b"TEST");
        harness.expire_sessions();

        let (action, _) = harness.outgoing(first_addr, b"KEPT");
        assert!(action.is_ok(), "expected a kept payload, got {action:?}");

        let (action, init) = harness.outgoing(second_addr, b"DROPPED");
        assert!(
            matches!(action, Err(ServerError::QueueFull)),
            "expected a dropped payload, got {action:?}"
        );
        let (_, replies) = second.recv(&init);
        assert_eq!(replies.first().map(Vec::len), Some(112));
    }

    /// After the session expired, payloads that arrive before the client confirms a new session
    /// wait for it, and they go out in their order. A full queue drops the payload.
    #[test]
    fn payloads_wait_for_the_session_in_order() {
        let mut harness = Harness::new();
        let from = addr(CLIENT_ADDR);
        let mut client = harness.authorized_client(0, "first");
        harness.connect(&mut client, from, b"TEST");
        harness.expire_sessions();
        let replies = harness.rehandshake(&mut client, from);

        let (action, _) = harness.outgoing(from, &0u16.to_be_bytes());
        assert!(action.is_ok(), "expected a kept payload, got {action:?}");
        for index in 1..super::MAX_PENDING_PAYLOADS as u16 {
            let (action, bytes) = harness.outgoing(from, &index.to_be_bytes());
            assert!(action.is_ok(), "expected a kept payload, got {action:?}");
            assert!(bytes.is_empty());
        }
        let (action, bytes) = harness.outgoing(from, b"FULL");
        assert!(matches!(action, Err(ServerError::QueueFull)), "{action:?}");
        assert!(bytes.is_empty());

        // The first message of the client confirms the session.
        for reply in replies {
            let _ = harness.incoming(from, &reply);
        }
        let mut received = Vec::new();
        while let Some((to, message)) = harness.server.poll_transmit() {
            assert_eq!(to, from);
            received.push(client.recv(&message).0.expect("a payload"));
        }
        let expected: Vec<_> = (0..super::MAX_PENDING_PAYLOADS as u16)
            .map(|index| index.to_be_bytes().to_vec())
            .collect();
        assert_eq!(received, expected);
    }

    /// A sender that replays the initiation of a client from a spoofed address gets a tunnel,
    /// because a new tunnel knows no earlier timestamp of the client. The client never confirms a
    /// session at that address, so the tunnel keeps no payload and starts no handshake.
    #[test]
    fn a_tunnel_keeps_no_payload_before_its_client_confirms_a_session() {
        let mut harness = Harness::new();
        let spoofed = addr(CLIENT_ADDR);
        let mut client = harness.authorized_client(0, "first");

        // The response goes to the spoofed address, so the client never gets it.
        let init = client.send(b"TEST").expect("expected handshake init");
        let (action, _) = harness.incoming(spoofed, &init);
        assert!(
            matches!(action, Ok(IncomingAction::Reply { .. })),
            "expected a handshake response, got {action:?}"
        );

        let (action, message) = harness.outgoing(spoofed, b"DROPPED");
        assert!(
            matches!(action, Err(ServerError::Unconfirmed)),
            "expected a dropped payload, got {action:?}"
        );
        assert!(message.is_empty(), "the server starts no handshake");
        assert_eq!(harness.server.pending_budget.used_bytes(), 0);

        harness.now += REKEY_TIMEOUT;
        harness.server.update_timers(harness.now);
        assert_eq!(
            harness.transmitted(),
            vec![],
            "the server starts no handshake"
        );
    }

    /// The server removes a tunnel that its client does not confirm within `REKEY_TIMEOUT` after
    /// the handshake response. A confirmed tunnel stays.
    #[test]
    fn update_timers_removes_a_tunnel_that_its_client_does_not_confirm() {
        let mut harness = Harness::new();
        let unconfirmed = addr("192.168.1.1:1234");
        let confirmed = addr("192.168.1.2:1234");
        let mut first = harness.authorized_client(0, "first");
        let mut second = harness.authorized_client(1, "second");
        let _ = harness.establish(&mut first, unconfirmed, b"TEST");
        harness.connect(&mut second, confirmed, b"TEST");

        harness.now += REKEY_TIMEOUT - Duration::from_millis(1);
        harness.server.update_timers(harness.now);
        assert!(harness.server.active_tunnels.contains_key(&unconfirmed));

        harness.now += Duration::from_millis(1);
        harness.server.update_timers(harness.now);
        assert!(!harness.server.active_tunnels.contains_key(&unconfirmed));
        assert!(harness.server.active_tunnels.contains_key(&confirmed));
    }

    /// Each handshake response gives an unconfirmed client `REKEY_TIMEOUT` again. A client whose
    /// first response got lost repeats its initiation shortly before the deadline, and its tunnel
    /// stays.
    #[test]
    fn a_new_handshake_gives_an_unconfirmed_client_more_time() {
        let mut harness = Harness::new();
        let from = addr(CLIENT_ADDR);
        let mut client = harness.authorized_client(0, "first");

        // The response of the server gets lost.
        let init = client.send(b"TEST").expect("expected handshake init");
        let (action, _) = harness.incoming(from, &init);
        assert!(matches!(action, Ok(IncomingAction::Reply { .. })));

        harness.now += REKEY_TIMEOUT - Duration::from_millis(1);
        let replies = harness.rehandshake(&mut client, from);
        harness.now += Duration::from_millis(1);
        harness.server.update_timers(harness.now);
        assert!(harness.server.active_tunnels.contains_key(&from));

        // The messages of the client after the handshake confirm the tunnel.
        for reply in replies {
            let (action, _) = harness.incoming(from, &reply);
            assert!(action.is_ok(), "the server takes the message: {action:?}");
        }
        harness.now += REKEY_TIMEOUT;
        harness.server.update_timers(harness.now);
        let (action, message) = harness.outgoing(from, b"BACK");
        assert!(
            action.is_ok(),
            "expected an encrypted packet, got {action:?}"
        );
        assert_eq!(client.recv(&message).0.as_deref(), Some(&b"BACK"[..]));
    }

    #[test]
    fn a_revoked_identity_loses_both_directions_and_keeps_the_tunnel() {
        let mut harness = Harness::new();
        let from = addr(CLIENT_ADDR);
        let mut client = harness.authorized_client(0, "first");
        harness.connect(&mut client, from, b"TEST");

        harness.authz.revoke(&client.identity);

        let data = client.send(b"DROP").expect("a data message");
        assert!(matches!(
            harness.incoming(from, &data).0,
            Err(ServerError::Unauthorized)
        ));
        assert!(matches!(
            harness.outgoing(from, b"DROP").0,
            Err(ServerError::Unauthorized)
        ));
        assert!(harness.server.active_tunnels.contains_key(&from));
    }

    #[test]
    fn a_bad_data_message_keeps_the_tunnel() {
        let mut harness = Harness::new();
        let from = addr(CLIENT_ADDR);
        let mut client = harness.authorized_client(0, "first");
        harness.connect(&mut client, from, b"TEST");

        let mut data = client.send(b"CORRUPT").expect("a data message");
        let last = data.len() - 1;
        data[last] ^= 1;
        assert!(matches!(
            harness.incoming(from, &data).0,
            Err(ServerError::Protocol(wgx_proto::Error::InvalidAeadTag))
        ));

        let mut unknown_index = client.send(b"INDEX").expect("a data message");
        unknown_index[4..8].copy_from_slice(&0xdead_beefu32.to_le_bytes());
        assert!(matches!(
            harness.incoming(from, &unknown_index).0,
            Err(ServerError::Protocol(_))
        ));

        assert!(matches!(
            harness.incoming(from, &[0xff; 40]).0,
            Err(ServerError::Protocol(_))
        ));

        let data = client.send(b"STILL").expect("a data message");
        let (action, packet) = harness.incoming(from, &data);
        assert!(matches!(action, Ok(IncomingAction::Forward { .. })));
        assert_eq!(packet, b"STILL");
    }

    /// Changes the encrypted timestamp of a handshake initiation and computes `mac1` again. The
    /// result still carries the static key of the initiator, but the full handshake rejects it.
    fn with_corrupt_timestamp(init: &[u8], server_public: &PublicKey) -> Vec<u8> {
        // The encrypted timestamp starts after the type, the sender index, the ephemeral key and
        // the encrypted static key. mac1 covers all bytes before it.
        const TIMESTAMP_START: usize = 4 + 4 + 32 + 48;
        let mac1_start = init.len() - 32;
        let mut bytes = init.to_vec();
        bytes[TIMESTAMP_START] ^= 0xff;

        let mac1_key = Blake2s256::new()
            .chain_update(b"mac1----")
            .chain_update(server_public.as_bytes())
            .finalize();
        let mut mac1 = Blake2sMac::<U16>::new_from_slice(&mac1_key).expect("a valid key length");
        Update::update(&mut mac1, &bytes[..mac1_start]);
        bytes[mac1_start..mac1_start + 16].copy_from_slice(&mac1.finalize_fixed());
        bytes
    }

    /// Checks that a failed handshake does not bind the address to the static key.
    ///
    /// An initiation carries a static key, but only a full handshake proves that the initiator
    /// holds the private key. If a failed handshake binds the address, an attacker can spoof the
    /// address of an endhost and block its handshakes until the tunnel expires.
    ///
    /// The test sends a forged initiation. The initiation has the static key of an authorized
    /// identity and a valid `mac1`, but a wrong encrypted timestamp.
    #[test]
    fn a_failed_handshake_does_not_bind_the_address() {
        let mut harness = Harness::new();
        let from = addr(CLIENT_ADDR);
        let mut endhost = harness.authorized_client(0, "endhost");
        let mut other = harness.authorized_client(1, "other");

        let init = other.send(b"FORGED").expect("expected handshake init");
        let forged = with_corrupt_timestamp(&init, &harness.server_public);
        let (action, _) = harness.incoming(from, &forged);
        assert!(
            matches!(
                action,
                Err(ServerError::Protocol(wgx_proto::Error::InvalidAeadTag))
            ),
            "the full handshake must reject the forged initiation, got {action:?}"
        );
        assert_eq!(harness.server.active_tunnel_count(), 0);

        harness.connect(&mut endhost, from, b"ENDHOST");
        assert_eq!(harness.server.active_tunnel_count(), 1);
        assert_eq!(
            harness.server.active_tunnels[&from].peer_static,
            endhost.identity
        );
    }

    /// A socket address belongs to the identity that established the tunnel on it. A second
    /// identity must not take that address over, because the address is the address of an
    /// endhost, and an initiator can spoof it.
    ///
    /// The handshake initiation of the second identity goes to the tunnel of the first
    /// identity, and that tunnel rejects the static key of the initiator with
    /// [`wgx_proto::Error::WrongKey`]. The server answers nothing and keeps the tunnel. The
    /// second identity is authorized here, so authorization alone does not earn an address.
    #[test]
    fn a_new_identity_cannot_take_over_the_address_of_an_active_tunnel() {
        let mut harness = Harness::new();
        let from = addr(CLIENT_ADDR);
        let mut old = harness.authorized_client(0, "first");
        let mut new = harness.authorized_client(1, "second");
        harness.connect(&mut old, from, b"OLD");

        let init = new.send(b"NEW").expect("expected handshake init");
        let (action, _) = harness.incoming(from, &init);
        assert!(
            matches!(
                action,
                Err(ServerError::Protocol(wgx_proto::Error::WrongKey))
            ),
            "the handshake of the new identity must not be accepted, got {action:?}"
        );
        assert_eq!(
            harness.server.active_tunnels[&from].peer_static, old.identity,
            "the address must still hold the tunnel of the first identity"
        );
    }

    /// A restarted client that pins its identity gets a new tunnel session on the same address at
    /// once, and does not have to wait for the old tunnel to expire.
    #[test]
    fn the_same_identity_re_establishes_a_tunnel_on_the_same_address() {
        let mut harness = Harness::new();
        let from = addr(CLIENT_ADDR);
        let mut first = harness.authorized_client(0, "first");
        harness.connect(&mut first, from, b"ONE");

        // The client restarts with the same static identity and reuses its source port.
        let mut second = harness.authorized_client(0, "first");
        harness.connect(&mut second, from, b"TWO");

        assert_eq!(
            harness.server.active_tunnels[&from].peer_static, second.identity,
            "the address must still hold the tunnel of the same identity"
        );
    }
}
