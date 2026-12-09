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
//! # Wireguard-inspired Edgetun Tunnel server
//!
//! The [crate::data::server::EdgeTunServerState] manages the tunnel state for
//! multiple clients. On the _inbound_ path, it decapsulates and verifies
//! WireGuard-Frames, containing fragments of tunneled packets, reassembles the
//! fragments, checks provided policies and dispatches the packets.
//!
//! On the outbound path, it fragments outgoing packets and encapsulates the
//! fragments.

use std::{
    collections::{HashMap, VecDeque, hash_map::Entry},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::Arc,
    time::{Instant, SystemTime},
};

use chacha20::ChaCha8Rng;
use rand::{Rng, SeedableRng};
use scion_sdk_buffer_pool::{BufferPool, PacketBuf};
pub use wgx_proto::queued::PendingBudget;
use wgx_proto::{
    RecvAction, StaticKeypair, TunnelConfig, TunnelState,
    handshake::peer_identity,
    queued::{QueuedTunnel, Transmit},
    rate_limiter::{BuildError, RateLimiter, Verdict},
    wire::{Message, parse},
};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::{
    data::common::{AsSocketAddr, HEADROOM, MAX_DATAGRAM_LEN, TAILROOM},
    fragmenting::{
        Defragmenter, FragmentFrameRef, Fragmenter, FragmenterSendError, MAX_FRAMES,
        MAX_PACKET_SIZE,
        metrics::{DefragmentMetrics, FragmentMetrics},
        proto::FragmentFrameHeader,
    },
};

/// Note that while the local index is represented as a u32, the actual entropy
/// is only 24 bits: The local index is left-shifted and used as the 24 most
/// significant bits of the sender index of the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct LocalIdx(u32);

impl LocalIdx {
    fn from_u32(v: u32) -> Self {
        Self(v)
    }

    fn from_receiver_idx(r: u32) -> Self {
        Self(r >> 8)
    }

    fn as_u32(&self) -> u32 {
        self.0
    }
}

/// The maximum number of retries for generating a random local index.
const MAX_IDX_RETRIES: usize = 256;

/// The socket address in the handshake response of the server.
///
/// A SCION address does not fit into the response. A client of `ana-gotatun`
/// accepts only the response with an address, so the server sends this one.
const RESPONSE_SOCKADDR: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));

/// The largest number of free buffers in the pool of the fragments. A packet
/// has at most [`MAX_FRAMES`] fragments.
const FRAGMENT_POOL_MAX_IDLE: usize = MAX_FRAMES;

/// The largest number of fragments that a tunnel keeps while it holds no
/// session.
pub const MAX_PENDING_FRAGMENTS: usize = 256;

/// The largest number of free buffers in the pool of the reassembled packets.
/// Each buffer holds [`MAX_PACKET_SIZE`] bytes, so the pool keeps few of them.
const PACKET_POOL_MAX_IDLE: usize = 4;

/// The number of reassembly queues of the defragmenter of a tunnel.
const DEFRAG_QUEUE_COUNT: usize = 8;

/// Authorization provider for WireGuard-based edge-tun tunnels.
///
/// Implementors decide whether a given WireGuard static identity is allowed to
/// open a tunnel and, if so, which tunnel address (`T`) to assign to it.
pub trait EdgeTunAuthz<T>: Send + Sync {
    /// If the `identity` is authorized, returns the associated tunnel address (T).
    ///
    /// Implementations MUST NOT re-assign identites. I.e.,
    /// ```text
    /// ∀ t0, t1, s:
    ///   is_authorized(t0, s) == Some(a) implies
    ///    is_authorized(t1, s) ∈ {None, Some(a)}
    /// ```
    ///
    /// ## Implementation notes
    ///
    /// The call should return as quickly as possible and MUST NOT perform any
    /// I/O on the critical path.
    fn is_authorized(&self, now: Instant, identity: &PublicKey) -> Option<T>;
}

/// An [InboundTrafficPolicy] specifies the traffic policies for inbound tunnel traffic.
pub trait InboundTrafficPolicy<T>: Send + Sync {
    /// Returns true if `packet` meets the policy requirements, for the tunnel identifier.
    fn check_inbound_policy(&self, identity: &PublicKey, tunnel_remote: &T, packet: &[u8]) -> bool;
}

/// What the caller does with the buffer after
/// [`EdgeTunServerState::handle_incoming_packet`].
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum IncomingAction {
    /// The message needs no action. Examples are a keepalive and a fragment of
    /// a packet that is not complete.
    Nothing,
    /// The packet of the buffer is a message for the sender, for example a
    /// handshake response or a cookie reply.
    Reply,
    /// The packet of the buffer is an IP packet from the tunnel. The packet
    /// passed the inbound traffic policy.
    Forward,
}

/// The error of a method of [`EdgeTunServerState`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ServerError {
    /// The server holds no authorized tunnel for the message or the packet.
    #[error("no authorized tunnel")]
    NoTunnel,
    /// The authorization layer does not authorize the identity of the
    /// initiator of a handshake.
    #[error("the identity of the initiator is not authorized")]
    Unauthorized,
    /// The rate limiter drops the handshake. The handshake holds a valid
    /// cookie, but its source sent too many handshakes while the server is
    /// under load.
    #[error("the rate limiter drops the handshake")]
    RateLimited,
    /// Another tunnel holds the tunnel address of the identity of the
    /// initiator.
    #[error("another tunnel holds the tunnel address of the identity")]
    AddressInUse,
    /// The server found no free local index for a new tunnel.
    #[error("no free local index for a new tunnel")]
    NoFreeIndex,
    /// The inbound traffic policy drops the IP packet from the tunnel.
    #[error("the inbound traffic policy drops the packet")]
    PolicyDenied,
    /// The tunnel holds no session, and it has no room for the fragment: it
    /// already keeps [`MAX_PENDING_FRAGMENTS`] fragments, or the
    /// [`PendingBudget`] of the server is full. The fragment is lost.
    #[error("the tunnel has no room for the fragment")]
    QueueFull,
    /// The fragmenter cannot split the packet.
    #[error("cannot fragment the packet: {0}")]
    Fragment(#[from] FragmenterSendError),
    /// The WireGuard protocol rejected the message or the packet.
    #[error("protocol error: {0}")]
    Protocol(#[from] wgx_proto::Error),
    /// An internal error of the server.
    #[error("internal error of the server")]
    Internal,
}

/// Manages the state of a set of authorized, active tunnels and enforces
/// externally provided traffic policies. It associates a tunnel address (T)
/// with a network address (N) and a static identity, each of which uniquely
/// identify an active tunnel.
///
/// The tunnel address (T) is used to identify the correct tunnel for outgoing
/// packets. Note, however, that [EdgeTunServerState] is agnostic wrt. to the
/// protocol that is transported; it is up to the user to ensure that the
/// destination address of outgoing traffic corresponds to the tunnel address.
/// The network address (N) identifies the remote endpoint of an active
/// tunnel on the underlying network.
///
/// The address types are generalized to clearly indicate their function in the
/// context of [EdgeTunServerState] (identification of a tunnel state), and to
/// allow for testing without assuming a specific addressing scheme.
///
/// ## Authorization and address assignment
///
/// A key assumption is that identities are never re-used. As a consequence, a
/// client must re-generate a new static identity if it wants to use another
/// network address.
///
/// If an active tunnel exists for a network (tunnel) address, no new tunnel can
/// be created for that network (tunnel) address. The tunnel MUST first be
/// removed.
///
/// ## Buffers
///
/// The server decrypts each message in the buffer of the caller. It copies each
/// fragment of an outgoing packet into a buffer of its own pool, and it
/// encrypts the fragment in that buffer.
///
/// The server keeps each message for the network that is not a reply until
/// [`EdgeTunServerState::poll_transmit`] gives it out. These messages are the
/// fragments of the outgoing packets, the fragments that a tunnel kept until it
/// got a session, the keepalives, and the handshake initiations.
pub struct EdgeTunServerState<A, P, N, T> {
    active_tunnels: ActiveTunnels<N, T>,
    rate_limiter: RateLimiter,
    authz: Arc<A>,
    inbound_policy: Arc<P>,
    static_keypair: StaticKeypair,
    /// The pool of the fragments of the outgoing packets, and of the
    /// keepalives and the handshake initiations of the tunnels.
    fragment_pool: BufferPool,
    /// The limit of the bytes of the fragments that all tunnels keep while
    /// they hold no session.
    pending_budget: PendingBudget,
    /// The pool of the packets that the defragmenter reassembles from more
    /// than one fragment.
    packet_pool: BufferPool,
    fragment_size: u16,
    /// Metrics shared across every per-tunnel [`Fragmenter`].
    fragmenter_metrics: FragmentMetrics,
    /// Metrics shared across every per-tunnel [`Defragmenter`].
    defragmenter_metrics: DefragmentMetrics,
    /// The messages that wait for [`EdgeTunServerState::poll_transmit`], with
    /// the network address of their tunnel.
    transmit: VecDeque<(N, PacketBuf)>,
}

impl<A: EdgeTunAuthz<T>, P, N, T> EdgeTunServerState<A, P, N, T>
where
    N: std::fmt::Debug + Clone + Eq + std::hash::Hash + AsSocketAddr,
    T: std::fmt::Debug + Clone + Eq + std::hash::Hash,
    P: InboundTrafficPolicy<T>,
{
    /// Create a new [`EdgeTunServerState`].
    ///
    /// `handshake_limit` is the global limit of the [`RateLimiter`]: after this
    /// number of handshakes in one second, each handshake must carry a cookie.
    /// `pending_budget` limits the bytes of the fragments that all tunnels
    /// keep while they hold no session.
    ///
    /// # Errors
    ///
    /// Returns an error if [`RateLimiter::new`] does not accept
    /// `handshake_limit`, or if the operating system provides no random
    /// numbers.
    pub fn new(
        static_private: StaticSecret,
        handshake_limit: u64,
        authz: Arc<A>,
        inbound_policy: Arc<P>,
        fragment_size: u16,
        fragmenter_metrics: FragmentMetrics,
        defragmenter_metrics: DefragmentMetrics,
        pending_budget: PendingBudget,
        now: Instant,
    ) -> Result<Self, BuildError> {
        let static_keypair = StaticKeypair::new(static_private);
        Ok(Self {
            active_tunnels: ActiveTunnels::new(42),
            rate_limiter: RateLimiter::new(static_keypair.public(), handshake_limit, now)?,
            authz,
            static_keypair,
            inbound_policy,
            fragment_pool: BufferPool::new(MAX_DATAGRAM_LEN, FRAGMENT_POOL_MAX_IDLE),
            pending_budget,
            packet_pool: BufferPool::new(MAX_PACKET_SIZE, PACKET_POOL_MAX_IDLE),
            fragment_size,
            fragmenter_metrics,
            defragmenter_metrics,
            transmit: VecDeque::new(),
        })
    }

    /// Returns the number of active tunnels.
    pub fn active_tunnel_count(&self) -> usize {
        self.active_tunnels.active_tunnels.len()
    }

    /// Handles a message that arrived from the network address
    /// `network_remote`.
    ///
    /// The packet of `buf` is exactly the message. The method decrypts in
    /// place. After [`IncomingAction::Reply`] and [`IncomingAction::Forward`],
    /// the packet of `buf` is the message for the sender or the IP packet. If
    /// the defragmenter reassembles a packet from more than one fragment, the
    /// method replaces `buf` with a buffer that holds a copy of the packet.
    ///
    /// When the message gives a tunnel its session, the tunnel sends the
    /// fragments that it kept. After the call, send the reply first, and then
    /// the messages of [`EdgeTunServerState::poll_transmit`].
    ///
    /// The method adds a tunnel only after the full handshake succeeds. After
    /// each valid message, the tunnel takes `network_remote` as the network
    /// address of the client.
    ///
    /// ## Limitations
    ///
    /// The rate limiter counts the IP address and the port of
    /// `network_remote` as the source of a handshake, and the cookie mechanism
    /// ties the sender only to them, not to the full SCION endhost address. In
    /// the context of SCION, assuming trust in SCION border routers (meaning,
    /// the data plane path in a received packet represents the _actual_ path),
    /// reflection attacks are much more costly to pull off in SCION.
    pub fn handle_incoming_packet(
        &mut self,
        now: Instant,
        network_remote: N,
        buf: &mut PacketBuf,
    ) -> Result<IncomingAction, ServerError> {
        match self
            .rate_limiter
            .verify(now, network_remote.socket_addr(), buf)?
        {
            Verdict::Accept => {}
            Verdict::CookieReply { len } => {
                tracing::debug!(
                    ?network_remote,
                    "rate limiter under load: sending cookie reply"
                );
                keep(buf, 0, usize::from(len))?;
                return Ok(IncomingAction::Reply);
            }
            Verdict::Drop => {
                tracing::debug!(?network_remote, "the rate limiter drops the handshake");
                return Err(ServerError::RateLimited);
            }
            verdict => {
                tracing::error!(
                    ?network_remote,
                    ?verdict,
                    "unknown verdict of the rate limiter"
                );
                return Err(ServerError::Internal);
            }
        }

        // An initiation goes to the tunnel of the identity that it carries.
        // All other messages carry the local index of a tunnel.
        let local_idx = match route(&self.static_keypair, buf)? {
            Route::Index(local_idx) => local_idx,
            Route::Initiation(peer_static) => {
                let Some(tunnel_remote) = self.authz.is_authorized(now, &peer_static) else {
                    tracing::debug!(
                        ?network_remote,
                        "dropping HandshakeInit: peer not authorized"
                    );
                    return Err(ServerError::Unauthorized);
                };
                match self.active_tunnels.idx_by_identity(&peer_static) {
                    Some(local_idx) => local_idx,
                    None => {
                        return self.add_tunnel(
                            now,
                            network_remote,
                            peer_static,
                            tunnel_remote,
                            buf,
                        );
                    }
                }
            }
        };

        let authz = &self.authz;
        let Some(active) = self
            .active_tunnels
            .get_by_idx_or_remove(local_idx, |ident| {
                authz.is_authorized(now, &ident.identity).is_some()
            })
        else {
            tracing::debug!(
                ?network_remote,
                "dropping packet: no authorized tunnel found for index"
            );
            return Err(ServerError::NoTunnel);
        };
        let action = active.tunnel.recv_from_net(now, buf);
        if action.is_ok() {
            active.tunnel_ident.network_remote = network_remote;
        }
        drain_tunnel(active, &self.fragment_pool, &mut self.transmit);
        incoming_action(
            action?,
            active,
            &*self.inbound_policy,
            &self.packet_pool,
            buf,
        )
    }

    /// Adds a tunnel for the handshake initiation in `buf`, if the handshake
    /// succeeds.
    fn add_tunnel(
        &mut self,
        now: Instant,
        network_remote: N,
        peer_static: PublicKey,
        tunnel_remote: T,
        buf: &mut PacketBuf,
    ) -> Result<IncomingAction, ServerError> {
        if self.active_tunnels.has_tunnel_remote(&tunnel_remote) {
            tracing::debug!(
                ?network_remote,
                ?tunnel_remote,
                "dropping HandshakeInit: tunnel address in use"
            );
            return Err(ServerError::AddressInUse);
        }
        let Some(local_idx) = self.active_tunnels.next_free_local_idx() else {
            tracing::debug!(
                ?network_remote,
                "dropping HandshakeInit: no free local index"
            );
            return Err(ServerError::NoFreeIndex);
        };

        let mut state = TunnelState::new(
            TunnelConfig {
                static_keypair: self.static_keypair.clone(),
                peer_static_public: peer_static,
                preshared_key: None,
                peer_sockaddr: Some(RESPONSE_SOCKADDR),
                index: local_idx.as_u32(),
                persistent_keepalive: None,
            },
            now,
            SystemTime::now(),
        );
        let action = state.recv_from_net(now, buf)?;
        tracing::debug!(
            ?network_remote,
            ?tunnel_remote,
            "accepted new handshake, inserting tunnel"
        );
        let active = self.active_tunnels.insert(
            local_idx,
            ActiveTunnel {
                tunnel_ident: TunnelIdentifier {
                    network_remote,
                    tunnel_remote,
                    identity: peer_static,
                },
                tunnel: QueuedTunnel::new(
                    state,
                    MAX_PENDING_FRAGMENTS,
                    self.pending_budget.clone(),
                ),
                fragmenter: Fragmenter::new(
                    usize::from(self.fragment_size),
                    self.fragmenter_metrics.clone(),
                ),
                defragmenter: Defragmenter::new(
                    DEFRAG_QUEUE_COUNT,
                    self.defragmenter_metrics.clone(),
                ),
            },
        );
        incoming_action(
            action,
            active,
            &*self.inbound_policy,
            &self.packet_pool,
            buf,
        )
    }

    /// Updates the timers of all tunnels. Each keepalive and each handshake
    /// initiation that a tunnel asks for then waits for
    /// [`EdgeTunServerState::poll_transmit`].
    ///
    /// The method removes each tunnel that expired or whose identity lost its
    /// authorization. Call it at least once per second.
    pub fn update_timers(&mut self, now: Instant) {
        let authz = &self.authz;
        let pool = &self.fragment_pool;
        let transmit = &mut self.transmit;
        self.active_tunnels.retain(|at| {
            if authz
                .is_authorized(now, &at.tunnel_ident.identity)
                .is_none()
            {
                tracing::info!(
                    tunnel_remote=?at.tunnel_ident.tunnel_remote,
                    network_remote=?at.tunnel_ident.network_remote,
                    "evicting tunnel: authorization revoked"
                );
                return false;
            }

            let result = at.tunnel.update_timers(now);
            drain_tunnel(at, pool, transmit);
            let network_remote = &at.tunnel_ident.network_remote;
            match result {
                Ok(()) | Err(wgx_proto::Error::ConnectionExpired) => {}
                Err(e) => {
                    tracing::warn!(
                        ?network_remote,
                        tunnel_remote=?at.tunnel_ident.tunnel_remote,
                        err=?e,
                        "error when updating timers"
                    );
                }
            }
            if at.tunnel.state().is_expired() {
                tracing::debug!(
                    ?network_remote,
                    tunnel_remote=?at.tunnel_ident.tunnel_remote,
                    "evicting tunnel: session expired"
                );
                return false;
            }
            true
        });
    }

    /// Encrypts the IP packet `packet` for the tunnel of the tunnel address
    /// `tunnel_remote`.
    ///
    /// The method splits the packet into fragments. It copies each fragment
    /// into a buffer of its pool, and it encrypts the fragment in place.
    /// [`EdgeTunServerState::poll_transmit`] gives out the messages for the
    /// network. A tunnel without a session keeps the fragments, and it gives
    /// them out when it gets a session (see
    /// [`EdgeTunServerState::handle_incoming_packet`]).
    ///
    /// Call [`EdgeTunServerState::poll_transmit`] also when the method returns
    /// an error. Some fragments can be ready before the error.
    pub fn handle_outgoing_packet(
        &mut self,
        now: Instant,
        packet: &[u8],
        tunnel_remote: &T,
    ) -> Result<(), ServerError> {
        let authz = &self.authz;
        let Some(at) = self
            .active_tunnels
            .get_by_tunnel_remote_or_remove(tunnel_remote, |ident| {
                authz
                    .is_authorized(now, &ident.identity)
                    .is_some_and(|x| x == ident.tunnel_remote)
            })
        else {
            tracing::debug!(
                ?tunnel_remote,
                "dropping outgoing packet: no active tunnel for tunnel address"
            );
            return Err(ServerError::NoTunnel);
        };
        tracing::trace!(
            tunnel_remote=?tunnel_remote,
            network_remote=?at.tunnel_ident.network_remote,
            "sending outgoing packet via tunnel"
        );

        let tunnel = &mut at.tunnel;
        let pool = &self.fragment_pool;
        let mut result = Ok(());
        let fragmented = at.fragmenter.send(packet, |frame| {
            if result.is_ok() {
                result = seal_fragment(now, &frame, tunnel, pool);
            }
        });
        drain_tunnel(at, pool, &mut self.transmit);
        fragmented?;
        result
    }

    /// Returns the next message for the network, with the network address to
    /// send it to.
    ///
    /// Call this after each call of
    /// [`EdgeTunServerState::handle_incoming_packet`],
    /// [`EdgeTunServerState::handle_outgoing_packet`] and
    /// [`EdgeTunServerState::update_timers`], until it returns `None`.
    pub fn poll_transmit(&mut self) -> Option<(N, PacketBuf)> {
        self.transmit.pop_front()
    }
}

/// The tunnel that a message goes to.
enum Route {
    /// A handshake initiation goes to the tunnel of the identity that it
    /// carries.
    Initiation(PublicKey),
    /// All other messages go to the tunnel of the local index that they carry.
    Index(LocalIdx),
}

/// Reads the tunnel that the message in `buf` goes to.
fn route(static_keypair: &StaticKeypair, buf: &mut [u8]) -> Result<Route, ServerError> {
    let receiver_idx = match parse(buf).map_err(wgx_proto::Error::from)? {
        Message::HandshakeInit(init) => {
            let identity = peer_identity(static_keypair, init)?;
            return Ok(Route::Initiation(PublicKey::from(
                identity.peer_static_public,
            )));
        }
        Message::HandshakeResp(resp) => resp.head.receiver_idx.get(),
        Message::CookieReply(reply) => reply.receiver_idx.get(),
        Message::Data(data) => data.header.receiver_idx.get(),
        _ => return Err(wgx_proto::Error::UnexpectedPacket.into()),
    };
    Ok(Route::Index(LocalIdx::from_receiver_idx(receiver_idx)))
}

/// Converts the result of a tunnel into the action for the caller.
///
/// For a fragment, the function gives the fragment to the defragmenter of the
/// tunnel and checks the inbound traffic policy on a complete packet.
fn incoming_action<N, T, P>(
    action: RecvAction,
    active: &mut ActiveTunnel<N, T>,
    inbound_policy: &P,
    packet_pool: &BufferPool,
    buf: &mut PacketBuf,
) -> Result<IncomingAction, ServerError>
where
    N: std::fmt::Debug,
    T: std::fmt::Debug,
    P: InboundTrafficPolicy<T>,
{
    let (offset, len) = match action {
        RecvAction::Send { len } => {
            keep(buf, 0, usize::from(len))?;
            return Ok(IncomingAction::Reply);
        }
        RecvAction::Nothing | RecvAction::Data { len: 0, .. } => {
            return Ok(IncomingAction::Nothing);
        }
        RecvAction::Data { offset, len } => (usize::from(offset), usize::from(len)),
        action => {
            tracing::error!(
                network_remote=?active.tunnel_ident.network_remote,
                ?action,
                "unknown result of the tunnel for an incoming message"
            );
            return Err(ServerError::Internal);
        }
    };

    let frame = &buf[offset..offset + len];
    let whole_packet =
        FragmentFrameHeader::from_slice(frame).is_some_and(|header| header.is_whole_packet());
    let packet = match active.defragmenter.recv(frame) {
        Ok(Some(packet)) => packet,
        Ok(None) => return Ok(IncomingAction::Nothing),
        Err(err) => {
            tracing::debug!(%err, "defragmenter error on inbound packet");
            return Ok(IncomingAction::Nothing);
        }
    };
    let ident = &active.tunnel_ident;
    if !inbound_policy.check_inbound_policy(&ident.identity, &ident.tunnel_remote, packet.payload) {
        tracing::debug!(
            network_remote=?ident.network_remote,
            tunnel_remote=?ident.tunnel_remote,
            "inbound packet dropped by policy"
        );
        return Err(ServerError::PolicyDenied);
    }
    tracing::trace!(
        network_remote=?ident.network_remote,
        tunnel_remote=?ident.tunnel_remote,
        len=packet.payload.len(),
        "inbound packet passed policy, forwarding to tunnel"
    );

    if whole_packet {
        let packet_len = packet.payload.len();
        keep(buf, offset + FragmentFrameHeader::SIZE, packet_len)?;
    } else {
        let copy =
            PacketBuf::copy_with_room(packet_pool, 0, packet.payload, 0).map_err(internal)?;
        *buf = copy;
    }
    Ok(IncomingAction::Forward)
}

/// Copies `frame` into a buffer from `pool`, and gives the buffer to `tunnel`.
fn seal_fragment(
    now: Instant,
    frame: &FragmentFrameRef<'_>,
    tunnel: &mut QueuedTunnel,
    pool: &BufferPool,
) -> Result<(), ServerError> {
    let mut buf =
        PacketBuf::copy_with_room(pool, HEADROOM, frame.fragment, TAILROOM).map_err(internal)?;
    let header = buf
        .take_headroom(FragmentFrameHeader::SIZE)
        .map_err(internal)?;
    frame.header.copy_to_slice(header);

    tunnel.send(now, buf).map_err(|err| {
        match err {
            wgx_proto::Error::QueueFull => {
                tracing::debug!("dropping fragment, the tunnel has no room for it");
                ServerError::QueueFull
            }
            err => err.into(),
        }
    })
}

/// Moves each message that the tunnel of `active` gives out into `transmit`,
/// with the network address of the tunnel. A keepalive or a handshake
/// initiation goes into a buffer from `pool`.
fn drain_tunnel<N: Clone + std::fmt::Debug, T>(
    active: &mut ActiveTunnel<N, T>,
    pool: &BufferPool,
    transmit: &mut VecDeque<(N, PacketBuf)>,
) {
    let network_remote = &active.tunnel_ident.network_remote;
    while let Some(message) = active.tunnel.poll_transmit() {
        let message = match message {
            Transmit::Data(message) => message,
            Transmit::Control(bytes) => {
                match PacketBuf::copy_with_room(pool, 0, bytes, 0) {
                    Ok(message) => message,
                    Err(_) => {
                        tracing::debug!(
                            ?network_remote,
                            "dropping a control message that does not fit into a buffer"
                        );
                        continue;
                    }
                }
            }
            _ => {
                tracing::error!(?network_remote, "dropping an unknown message of the tunnel");
                continue;
            }
        };
        transmit.push_back((network_remote.clone(), message));
    }
}

/// Makes the `len` bytes at `offset` of the packet the new packet of `buf`.
fn keep(buf: &mut PacketBuf, offset: usize, len: usize) -> Result<(), ServerError> {
    buf.keep(offset, len).map_err(internal)
}

/// Logs `err`, and returns [`ServerError::Internal`].
fn internal(err: impl std::fmt::Display) -> ServerError {
    tracing::error!(%err, "internal error of the edge-tun server");
    ServerError::Internal
}

/// A tunnel identifier associates three different identifiers for a tunnel:
///
/// * The remote network address (N).
/// * The remote tunnel address (T).
/// * The static identity.
#[derive(Debug, Clone)]
struct TunnelIdentifier<N, T> {
    network_remote: N,
    tunnel_remote: T,
    identity: PublicKey,
}

struct ActiveTunnel<N, T> {
    tunnel_ident: TunnelIdentifier<N, T>,
    tunnel: QueuedTunnel,
    fragmenter: Fragmenter,
    defragmenter: Defragmenter,
}

/// Manages the current set of active tunnels and provides specific accessor
/// operations required by the TunnServer while maintaining invariants.
///
/// ## Invariants
///
/// The set of active tunnels can be modeled as a subset of `N⨯T⨯S`, `N` and `T`
/// are the set of network and tunnel addresses and `S` is the set of
/// identities. A tunnel address or an identity uniquely identifies an active
/// tunnel. In other words, for any two tuples `(a_N,a_T,a_S)` and
/// `(b_N,b_T,b_S)` it holds that `a_T == b_T iff a_S == b_S`.
struct ActiveTunnels<N, T> {
    identities: HashMap<PublicKey, LocalIdx>,
    tunnel_remote: HashMap<T, LocalIdx>,
    active_tunnels: HashMap<LocalIdx, ActiveTunnel<N, T>>,
    rng_state: chacha20::ChaCha8Rng,
}

impl<N, T> ActiveTunnels<N, T>
where
    N: std::fmt::Debug + Clone + Eq + std::hash::Hash,
    T: std::fmt::Debug + Clone + Eq + std::hash::Hash,
{
    fn new(seed: u64) -> Self {
        Self {
            identities: Default::default(),
            tunnel_remote: Default::default(),
            active_tunnels: Default::default(),
            rng_state: ChaCha8Rng::seed_from_u64(seed),
        }
    }

    /// Returns the active tunnel for given `local_idx`. The `should_retain`
    /// allows the caller to immediately remove a stale entry.
    fn get_by_idx_or_remove<F>(
        &mut self,
        local_idx: LocalIdx,
        should_retain: F,
    ) -> Option<&'_ mut ActiveTunnel<N, T>>
    where
        F: FnOnce(&TunnelIdentifier<N, T>) -> bool,
    {
        let Entry::Occupied(occupied_entry) = self.active_tunnels.entry(local_idx) else {
            return None;
        };

        let occupied_entry_ref = occupied_entry.get();
        if !should_retain(&occupied_entry_ref.tunnel_ident) {
            self.tunnel_remote
                .remove(&occupied_entry_ref.tunnel_ident.tunnel_remote);
            self.identities
                .remove(&occupied_entry_ref.tunnel_ident.identity);
            occupied_entry.remove();
            return None;
        }
        Some(occupied_entry.into_mut())
    }

    /// Returns the local index of the tunnel of `identity`.
    fn idx_by_identity(&self, identity: &PublicKey) -> Option<LocalIdx> {
        self.identities.get(identity).copied()
    }

    /// Returns true if a tunnel holds the tunnel address `tunnel_remote`.
    fn has_tunnel_remote(&self, tunnel_remote: &T) -> bool {
        self.tunnel_remote.contains_key(tunnel_remote)
    }

    /// Inserts `tunnel` under `local_idx`.
    ///
    /// No other tunnel can hold `local_idx`, the tunnel address or the
    /// identity of `tunnel`.
    fn insert(
        &mut self,
        local_idx: LocalIdx,
        tunnel: ActiveTunnel<N, T>,
    ) -> &'_ mut ActiveTunnel<N, T> {
        self.tunnel_remote
            .insert(tunnel.tunnel_ident.tunnel_remote.clone(), local_idx);
        self.identities
            .insert(tunnel.tunnel_ident.identity, local_idx);
        self.active_tunnels
            .entry(local_idx)
            .insert_entry(tunnel)
            .into_mut()
    }

    fn get_by_tunnel_remote_or_remove<F>(
        &mut self,
        tunnel_remote: &T,
        should_retain: F,
    ) -> Option<&'_ mut ActiveTunnel<N, T>>
    where
        F: FnOnce(&TunnelIdentifier<N, T>) -> bool,
    {
        // XXX(dsd): For small problem sizes, this is good enough. For large
        // servers, the extra hop via the local idx must be removed.
        let lidx = self.tunnel_remote.get(tunnel_remote)?;
        self.get_by_idx_or_remove(*lidx, should_retain)
    }

    /// Retains only those entries for which the `predicate` returns `true`.
    fn retain<F>(&mut self, mut predicate: F) -> Vec<TunnelIdentifier<N, T>>
    where
        F: FnMut(&mut ActiveTunnel<N, T>) -> bool,
    {
        let mut to_be_removed = Vec::new();

        self.active_tunnels.retain(|_lidx, at| {
            let retain = predicate(at);
            if !retain {
                to_be_removed.push(at.tunnel_ident.clone())
            }
            retain
        });

        to_be_removed.iter().for_each(|ti| {
            self.tunnel_remote.remove(&ti.tunnel_remote);
            self.identities.remove(&ti.identity);
        });

        to_be_removed
    }

    fn next_free_local_idx(&mut self) -> Option<LocalIdx> {
        const MASK: u32 = !(0xFFu32 << 24);
        for _ in 0..MAX_IDX_RETRIES {
            let next_try = LocalIdx::from_u32(self.rng_state.next_u32() & MASK);
            if !self.active_tunnels.contains_key(&next_try) {
                return Some(next_try);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::{HashMap, VecDeque},
        net::{IpAddr, Ipv4Addr, SocketAddr},
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, Ordering},
        },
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
    use scion_sdk_observability::metrics::registry::MetricsRegistry;
    use wgx_proto::{
        rate_limiter::{BuildError, COOKIE_LIMIT, SOURCE_LIMIT},
        timers::{REJECT_AFTER_TIME, REKEY_TIMEOUT},
    };
    use x25519_dalek::{PublicKey, StaticSecret};

    use super::{
        EdgeTunAuthz, EdgeTunServerState, HEADROOM, InboundTrafficPolicy, IncomingAction, LocalIdx,
        MAX_DATAGRAM_LEN, MAX_PENDING_FRAGMENTS, PendingBudget, RESPONSE_SOCKADDR, ServerError,
    };
    use crate::{
        data::{
            client_state::{EdgeTunClientConfig, EdgeTunClientState},
            common::EdgePacketBufPool,
        },
        fragmenting::{
            FragmentFrameRef,
            metrics::{DefragmentMetrics, FragmentMetrics},
        },
    };

    /// The network address of the server, as a client sees it.
    const SERVER_ADDR: &str = "10.0.0.1:51820";
    const CLIENT_ADDR: &str = "127.0.0.1:51820";
    const OTHER_CLIENT_ADDR: &str = "127.0.0.1:51821";
    const HANDSHAKE_LIMIT: u64 = 100;
    /// The smallest global limit that the rate limiter takes.
    const LOW_LIMIT: u64 = SOURCE_LIMIT as u64 + 1;
    /// The fragment size of the server and of the clients.
    const FRAGMENT_SIZE: u16 = 1420;

    type Server = EdgeTunServerState<TestAuthz, TestPolicy, SocketAddr, IpAddr>;

    /// An authorization that maps public keys to tunnel addresses.
    #[derive(Default)]
    struct TestAuthz {
        entries: Mutex<HashMap<PublicKey, IpAddr>>,
    }

    impl TestAuthz {
        fn authorize(&self, identity: PublicKey, tunnel_addr: IpAddr) {
            self.entries.lock().unwrap().insert(identity, tunnel_addr);
        }

        fn revoke(&self, identity: &PublicKey) {
            self.entries.lock().unwrap().remove(identity);
        }
    }

    impl EdgeTunAuthz<IpAddr> for TestAuthz {
        fn is_authorized(&self, _now: Instant, identity: &PublicKey) -> Option<IpAddr> {
            self.entries.lock().unwrap().get(identity).copied()
        }
    }

    /// A policy that allows all traffic or no traffic.
    struct TestPolicy {
        allow: AtomicBool,
    }

    impl InboundTrafficPolicy<IpAddr> for TestPolicy {
        fn check_inbound_policy(
            &self,
            _identity: &PublicKey,
            _tunnel_remote: &IpAddr,
            _packet: &[u8],
        ) -> bool {
            self.allow.load(Ordering::Relaxed)
        }
    }

    fn wire_bytes(message: WgKind) -> Vec<u8> {
        Packet::from(message).into_bytes().to_vec()
    }

    /// A client of the current SDK: an [`EdgeTunClientState`] with an
    /// `ana-gotatun` tunnel.
    struct Client {
        state: EdgeTunClientState<SocketAddr>,
        identity: PublicKey,
    }

    impl Client {
        fn new(seed: u8, server_public: PublicKey, mtu: u16) -> Self {
            let static_secret = StaticSecret::from([seed; 32]);
            let identity = PublicKey::from(&static_secret);
            let metrics = MetricsRegistry::new();
            let config = EdgeTunClientConfig {
                peer_static: server_public,
                static_secret,
                rate_limit: 100,
                mtu,
                defrag_queue_counts: 8,
                persistent_keep_alive: None,
            };
            Self {
                state: EdgeTunClientState::new(
                    EdgePacketBufPool::new(16),
                    config,
                    FragmentMetrics::new(&metrics),
                    DefragmentMetrics::new(&metrics),
                ),
                identity,
            }
        }

        /// Sends the IP packet `packet`. Returns the messages for the server.
        fn send(&mut self, packet: &[u8]) -> Vec<Vec<u8>> {
            let mut messages = VecDeque::new();
            self.state
                .handle_outgoing_packet(Packet::copy_from(packet), &mut messages);
            messages.into_iter().map(wire_bytes).collect()
        }

        /// Takes a message of the server. Returns the IP packet that the
        /// message completes, if any, and the messages for the server.
        fn recv(&mut self, message: &[u8]) -> (Option<Vec<u8>>, Vec<Vec<u8>>) {
            let mut messages = VecDeque::new();
            let packet = match self.state.handle_incoming_packet(
                addr(SERVER_ADDR),
                Packet::copy_from(message),
                &mut messages,
            ) {
                TunnResult::WriteToTunnel(packet) => Some(packet.to_vec()),
                TunnResult::Done => None,
                other => panic!("the client rejected the message: {other:?}"),
            };
            (packet, messages.into_iter().map(wire_bytes).collect())
        }
    }

    /// An `ana-gotatun` tunnel without fragments, for the tests of the
    /// handshake.
    struct RawClient {
        tunn: Tunn,
        identity: PublicKey,
    }

    impl RawClient {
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
                    RESPONSE_SOCKADDR,
                ),
                identity,
            }
        }

        /// Starts a handshake, also while a handshake is in progress.
        fn initiate(&mut self) -> Vec<u8> {
            self.tunn
                .format_handshake_initiation(true)
                .expect("the client starts a handshake")
                .into_bytes()
                .to_vec()
        }

        /// Takes a message of the server. Returns the payload of a data
        /// message, if any, and the messages for the server. The payload is a
        /// fragment frame, or empty for a keepalive.
        fn recv(&mut self, message: &[u8]) -> (Option<Vec<u8>>, Vec<Vec<u8>>) {
            let wg = Packet::copy_from(message)
                .try_into_wg()
                .expect("the server sends WireGuard messages");
            let mut payload = None;
            let mut replies = Vec::new();
            match self.tunn.handle_incoming_packet(wg) {
                TunnResult::Done => {}
                TunnResult::WriteToTunnel(packet) => payload = Some(packet.to_vec()),
                TunnResult::WriteToNetwork(reply) => replies.push(wire_bytes(reply)),
                TunnResult::Err(err) => panic!("the client rejected the message: {err:?}"),
            }
            replies.extend(self.tunn.get_queued_packets().map(wire_bytes));
            (payload, replies)
        }
    }

    /// The result of [`Harness::incoming`].
    struct Incoming {
        action: Result<IncomingAction, ServerError>,
        /// The buffer after the call.
        buf: PacketBuf,
        /// The messages of `poll_transmit` after the call.
        sent: Vec<(SocketAddr, Vec<u8>)>,
    }

    /// The result of [`Harness::outgoing`].
    struct Outgoing {
        result: Result<(), ServerError>,
        /// The messages of `poll_transmit` after the call.
        sent: Vec<(SocketAddr, Vec<u8>)>,
    }

    /// A server, the buffers for it, and the time of the test.
    struct Harness {
        server: Server,
        authz: Arc<TestAuthz>,
        policy: Arc<TestPolicy>,
        server_public: PublicKey,
        recv_pool: BufferPool,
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
            let static_private = StaticSecret::from([200u8; 32]);
            let server_public = PublicKey::from(&static_private);
            let authz = Arc::new(TestAuthz::default());
            let policy = Arc::new(TestPolicy {
                allow: AtomicBool::new(true),
            });
            let metrics = MetricsRegistry::new();
            let now = Instant::now();
            Ok(Self {
                server: EdgeTunServerState::new(
                    static_private,
                    handshake_limit,
                    authz.clone(),
                    policy.clone(),
                    FRAGMENT_SIZE,
                    FragmentMetrics::new(&metrics),
                    DefragmentMetrics::new(&metrics),
                    pending_budget,
                    now,
                )?,
                authz,
                policy,
                server_public,
                recv_pool: BufferPool::new(MAX_DATAGRAM_LEN, 4),
                now,
            })
        }

        /// Returns a client that the server authorizes with the tunnel
        /// address `tunnel_addr`.
        fn client(&self, seed: u8, tunnel_addr: IpAddr) -> Client {
            self.client_with_mtu(seed, tunnel_addr, FRAGMENT_SIZE)
        }

        fn client_with_mtu(&self, seed: u8, tunnel_addr: IpAddr, mtu: u16) -> Client {
            let client = Client::new(seed, self.server_public, mtu);
            self.authz.authorize(client.identity, tunnel_addr);
            client
        }

        /// Gives `message` from `from` to the server.
        fn incoming(&mut self, from: SocketAddr, message: &[u8]) -> Incoming {
            let mut buf = PacketBuf::new(
                self.recv_pool
                    .get_copy(message)
                    .expect("the message fits into a receive buffer"),
            );
            let action = self.server.handle_incoming_packet(self.now, from, &mut buf);
            Incoming {
                action,
                buf,
                sent: self.transmitted(),
            }
        }

        /// Gives the IP packet `packet` for the tunnel address `to` to the
        /// server.
        fn outgoing(&mut self, to: IpAddr, packet: &[u8]) -> Outgoing {
            let result = self.server.handle_outgoing_packet(self.now, packet, &to);
            Outgoing {
                result,
                sent: self.transmitted(),
            }
        }

        /// Returns all messages of `poll_transmit`.
        fn transmitted(&mut self) -> Vec<(SocketAddr, Vec<u8>)> {
            std::iter::from_fn(|| self.server.poll_transmit())
                .map(|(to, message)| (to, message.to_vec()))
                .collect()
        }

        /// Runs the handshake of `client` from `from`. Returns the messages
        /// that the client sends after the handshake. They carry `packet`.
        fn establish(
            &mut self,
            client: &mut Client,
            from: SocketAddr,
            packet: &[u8],
        ) -> Vec<Vec<u8>> {
            let messages = client.send(packet);
            let [init] = &messages[..] else {
                panic!("expected one handshake initiation, got {messages:?}");
            };
            let incoming = self.incoming(from, init);
            assert!(
                matches!(incoming.action, Ok(IncomingAction::Reply)),
                "expected a handshake response, got {:?}",
                incoming.action
            );
            assert_eq!(incoming.buf.len(), 112, "the response carries an address");
            let (packet, replies) = client.recv(&incoming.buf);
            assert_eq!(packet, None);
            replies
        }

        /// Runs the handshake of `client` from `from`, and delivers the first
        /// packet of the client.
        fn connect(&mut self, client: &mut Client, from: SocketAddr, packet: &[u8]) {
            let replies = self.establish(client, from, packet);
            let mut forwarded = false;
            for reply in replies {
                let incoming = self.incoming(from, &reply);
                match incoming.action {
                    Ok(IncomingAction::Forward) => {
                        assert_eq!(&incoming.buf[..], packet);
                        forwarded = true;
                    }
                    Ok(IncomingAction::Nothing) => {}
                    action => panic!("unexpected action: {action:?}"),
                }
            }
            assert!(forwarded, "the first packet of the client must arrive");
        }

        /// Sends one handshake for each of `count` identities that the
        /// server does not authorize, each from its own IPv4 address. The rate
        /// limiter counts each handshake, and the server rejects it.
        fn load(&mut self, count: u8) {
            for seed in 0..count {
                let init = RawClient::new(100 + seed, self.server_public).initiate();
                let from = SocketAddr::from(([10, 1, 0, seed], 1234));
                let action = self.incoming(from, &init).action;
                assert!(
                    matches!(action, Err(ServerError::Unauthorized)),
                    "expected an unauthorized handshake, got {action:?}"
                );
            }
        }
    }

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn tunnel_addr() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))
    }

    fn tunnel_addr2() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))
    }

    /// Changes the encrypted timestamp of a handshake initiation and computes
    /// `mac1` again. The result still carries the static key of the
    /// initiator, but the full handshake rejects it.
    fn with_corrupt_timestamp(init: &[u8], server_public: &PublicKey) -> Vec<u8> {
        // The encrypted timestamp starts after the type, the sender index, the
        // ephemeral key and the encrypted static key. mac1 covers all bytes
        // before it.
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

    // ## LocalIdx round-trip

    /// The documented invariant: `from_receiver_idx(x << 8) == x` for any
    /// `LocalIdx` value x whose top 8 bits are zero (as guaranteed by the
    /// MASK in next_free_local_idx).
    #[test]
    fn local_idx_round_trip() {
        for raw in [0u32, 1, 0xFF_FF_FF, 0x12_34_56] {
            let idx = LocalIdx::from_u32(raw);
            // WireGuard sender index = local_idx << 8
            let sender_index: u32 = raw << 8;
            let recovered = LocalIdx::from_receiver_idx(sender_index);
            assert_eq!(idx, recovered, "round-trip failed for raw={:#010x}", raw);
        }
    }

    /// Any byte in the lower 8 bits of the sender index must be masked away.
    #[test]
    fn local_idx_lower_byte_is_ignored() {
        let raw = 0x00_AB_CD_EFu32;
        let idx = LocalIdx::from_u32(raw);
        // Any lower byte value should still recover `idx`.
        for low_byte in [0u32, 1, 127, 255] {
            let sender_index = (raw << 8) | low_byte;
            let recovered = LocalIdx::from_receiver_idx(sender_index);
            assert_eq!(idx, recovered, "lower byte={} not masked", low_byte);
        }
    }

    // ## Construction

    #[test]
    fn a_handshake_limit_that_the_rate_limiter_does_not_take_is_an_error() {
        assert!(matches!(
            Harness::with_limit(u64::from(SOURCE_LIMIT)),
            Err(BuildError::InvalidLimit(_))
        ));
    }

    // ## Handshake

    #[test]
    fn garbage_is_a_protocol_error() {
        let mut harness = Harness::new();
        let incoming = harness.incoming(addr(CLIENT_ADDR), &[0xFFu8; 128]);
        assert!(matches!(incoming.action, Err(ServerError::Protocol(_))));
        assert_eq!(harness.server.active_tunnel_count(), 0);
    }

    #[test]
    fn a_handshake_of_an_unauthorized_identity_gets_no_answer() {
        let mut harness = Harness::new();
        let mut client = Client::new(1, harness.server_public, FRAGMENT_SIZE);
        let init = client.send(&[0u8; 64]).remove(0);
        let incoming = harness.incoming(addr(CLIENT_ADDR), &init);
        assert!(matches!(incoming.action, Err(ServerError::Unauthorized)));
        assert_eq!(harness.server.active_tunnel_count(), 0);
    }

    #[test]
    fn handshake_succeeds_for_authorized_client() {
        let mut harness = Harness::new();
        let mut client = harness.client(1, tunnel_addr());
        assert_eq!(harness.server.active_tunnel_count(), 0);

        harness.connect(&mut client, addr(CLIENT_ADDR), &[0u8; 1]);
        assert_eq!(harness.server.active_tunnel_count(), 1);
    }

    /// A client of `ana-gotatun` accepts only the handshake response with an
    /// address. It reads the address `0.0.0.0:0` from the response of the
    /// server, so the server encodes the address as `ana-gotatun` does.
    #[test]
    fn the_response_carries_the_address_that_the_client_of_gotatun_reads() {
        let mut harness = Harness::new();
        let mut client = RawClient::new(1, harness.server_public);
        harness.authz.authorize(client.identity, tunnel_addr());

        let init = client.initiate();
        let incoming = harness.incoming(addr(CLIENT_ADDR), &init);
        assert!(matches!(incoming.action, Ok(IncomingAction::Reply)));
        assert_eq!(incoming.buf.len(), 112);
        let (_, replies) = client.recv(&incoming.buf);
        assert!(!replies.is_empty(), "the client confirms the session");
        assert_eq!(
            client.tunn.get_initiator_remote_sockaddr(),
            Some(RESPONSE_SOCKADDR)
        );
    }

    /// An initiation carries a static key, but only a full handshake proves
    /// that the initiator holds the private key. A failed handshake must not
    /// add a tunnel, because the tunnel binds the tunnel address of the
    /// identity.
    ///
    /// The test sends a forged initiation. The initiation has the static key of
    /// an authorized identity and a valid `mac1`, but a wrong encrypted
    /// timestamp.
    #[test]
    fn a_failed_handshake_creates_no_tunnel() {
        let mut harness = Harness::new();
        let from = addr(CLIENT_ADDR);
        let mut forger = RawClient::new(1, harness.server_public);
        harness.authz.authorize(forger.identity, tunnel_addr());

        let forged = with_corrupt_timestamp(&forger.initiate(), &harness.server_public);
        let action = harness.incoming(from, &forged).action;
        assert!(
            matches!(
                action,
                Err(ServerError::Protocol(wgx_proto::Error::InvalidAeadTag))
            ),
            "the full handshake must reject the forged initiation, got {action:?}"
        );
        assert_eq!(harness.server.active_tunnel_count(), 0);

        let mut client = harness.client(1, tunnel_addr());
        harness.connect(&mut client, from, b"CLIENT");
        assert_eq!(harness.server.active_tunnel_count(), 1);
    }

    #[test]
    fn an_initiation_with_a_wrong_mac1_gets_no_answer() {
        let mut harness = Harness::new();
        let mut client = RawClient::new(1, harness.server_public);
        harness.authz.authorize(client.identity, tunnel_addr());
        let mut init = client.initiate();
        let mac1 = init.len() - 32;
        init[mac1] ^= 1;

        let incoming = harness.incoming(addr(CLIENT_ADDR), &init);
        assert!(
            matches!(
                incoming.action,
                Err(ServerError::Protocol(wgx_proto::Error::InvalidMac))
            ),
            "expected a wrong mac1, got {:?}",
            incoming.action
        );
        assert!(incoming.sent.is_empty());
        assert_eq!(harness.server.active_tunnel_count(), 0);
    }

    /// The tunnel of an identity rejects an initiation that it already
    /// answered. A replay from another network address does not move the
    /// tunnel to that address.
    #[test]
    fn a_replayed_initiation_is_rejected() {
        let mut harness = Harness::new();
        let from = addr(CLIENT_ADDR);
        let mut client = harness.client(1, tunnel_addr());
        let messages = client.send(b"FIRST");
        let [init] = &messages[..] else {
            panic!("expected one handshake initiation, got {messages:?}");
        };
        let incoming = harness.incoming(from, init);
        assert!(matches!(incoming.action, Ok(IncomingAction::Reply)));
        let (_, replies) = client.recv(&incoming.buf);
        for reply in replies {
            let _ = harness.incoming(from, &reply);
        }

        for replay_from in [from, addr(OTHER_CLIENT_ADDR)] {
            let incoming = harness.incoming(replay_from, init);
            assert!(
                matches!(
                    incoming.action,
                    Err(ServerError::Protocol(
                        wgx_proto::Error::WrongTai64nTimestamp
                    ))
                ),
                "expected a rejected replay from {replay_from}, got {:?}",
                incoming.action
            );
            assert!(incoming.sent.is_empty());
        }

        // The session of the first handshake still works, at the network
        // address of the client.
        let incoming = harness.incoming(from, &client.send(b"STILL").remove(0));
        assert!(matches!(incoming.action, Ok(IncomingAction::Forward)));
        assert_eq!(&incoming.buf[..], b"STILL");
        let Outgoing { result, sent } = harness.outgoing(tunnel_addr(), b"BACK");
        assert!(result.is_ok());
        let [(to, message)] = &sent[..] else {
            panic!("expected one message, got {sent:?}");
        };
        assert_eq!(*to, from);
        assert_eq!(client.recv(message).0.as_deref(), Some(&b"BACK"[..]));
    }

    /// After `handshake_limit` handshakes in one second, the server answers
    /// each handshake with a cookie reply. One second later, it takes
    /// handshakes without a cookie again, also when no tunnel exists.
    #[test]
    fn the_server_demands_cookies_after_the_handshake_limit_for_one_second() {
        let mut harness = Harness::with_limit(LOW_LIMIT).unwrap();
        harness.load(LOW_LIMIT as u8);
        assert_eq!(harness.server.active_tunnel_count(), 0);

        let init = RawClient::new(1, harness.server_public).initiate();
        let incoming = harness.incoming(addr(CLIENT_ADDR), &init);
        assert!(matches!(incoming.action, Ok(IncomingAction::Reply)));
        assert_eq!(incoming.buf.len(), 64, "the reply is a cookie reply");

        harness.now += Duration::from_millis(1_100);
        let init = RawClient::new(2, harness.server_public).initiate();
        let action = harness.incoming(addr(CLIENT_ADDR), &init).action;
        assert!(
            matches!(action, Err(ServerError::Unauthorized)),
            "after one second the server must stop demanding cookies, got {action:?}"
        );
    }

    /// After `handshake_limit` handshakes in one second, the server answers a
    /// handshake with a cookie reply. A client of `ana-gotatun` reads the
    /// cookie, and it completes the handshake with the cookie.
    #[test]
    fn a_client_completes_the_handshake_after_a_cookie_reply() {
        let mut harness = Harness::with_limit(LOW_LIMIT).unwrap();
        harness.load(LOW_LIMIT as u8);
        let from = addr(CLIENT_ADDR);
        let mut client = RawClient::new(1, harness.server_public);
        harness.authz.authorize(client.identity, tunnel_addr());

        let incoming = harness.incoming(from, &client.initiate());
        assert!(matches!(incoming.action, Ok(IncomingAction::Reply)));
        assert_eq!(incoming.buf.len(), 64, "the reply is a cookie reply");
        assert_eq!(client.recv(&incoming.buf), (None, vec![]));
        assert_eq!(harness.server.active_tunnel_count(), 0);

        let incoming = harness.incoming(from, &client.initiate());
        assert!(
            matches!(incoming.action, Ok(IncomingAction::Reply)),
            "the handshake with the cookie passes, got {:?}",
            incoming.action
        );
        assert_eq!(incoming.buf.len(), 112);
        assert_eq!(harness.server.active_tunnel_count(), 1);
    }

    /// While the server is under load, it drops a handshake with a valid
    /// cookie from a source that already sent the maximum number of such
    /// handshakes in this second.
    #[test]
    fn the_server_drops_too_many_handshakes_with_a_cookie_under_load() {
        let mut harness = Harness::with_limit(LOW_LIMIT).unwrap();
        harness.load(LOW_LIMIT as u8);
        let from = addr(CLIENT_ADDR);
        let mut client = RawClient::new(1, harness.server_public);

        let incoming = harness.incoming(from, &client.initiate());
        assert_eq!(incoming.buf.len(), 64, "the reply is a cookie reply");
        assert_eq!(client.recv(&incoming.buf), (None, vec![]));

        for _ in 0..COOKIE_LIMIT {
            let action = harness.incoming(from, &client.initiate()).action;
            assert!(
                matches!(action, Err(ServerError::Unauthorized)),
                "a handshake with the cookie passes the rate limiter, got {action:?}"
            );
        }
        let action = harness.incoming(from, &client.initiate()).action;
        assert!(
            matches!(action, Err(ServerError::RateLimited)),
            "expected a drop of the rate limiter, got {action:?}"
        );
    }

    /// When the same client sends a second HandshakeInit, the server reuses the
    /// tunnel of the identity.
    #[test]
    fn the_same_identity_reconnects() {
        let mut harness = Harness::new();
        let mut client = harness.client(1, tunnel_addr());
        harness.connect(&mut client, addr(CLIENT_ADDR), b"ONE");

        // The client restarts with the same static identity.
        let mut client = harness.client(1, tunnel_addr());
        harness.connect(&mut client, addr(CLIENT_ADDR), b"TWO");
        assert_eq!(harness.server.active_tunnel_count(), 1);
    }

    // ## Packets from the client

    /// A packet in one fragment leaves the buffer in place: the server
    /// decrypts it, and it skips the header of the data message and the
    /// fragment header.
    #[test]
    fn a_packet_from_the_client_is_forwarded_in_place() {
        let mut harness = Harness::new();
        let from = addr(CLIENT_ADDR);
        let mut client = harness.client(1, tunnel_addr());
        harness.connect(&mut client, from, b"FIRST");

        let payload = vec![0x55u8; 300];
        let messages = client.send(&payload);
        assert_eq!(messages.len(), 1);
        let incoming = harness.incoming(from, &messages[0]);
        assert!(matches!(incoming.action, Ok(IncomingAction::Forward)));
        assert_eq!(&incoming.buf[..], &payload[..]);
        assert_eq!(incoming.buf.headroom(), HEADROOM);
    }

    #[test]
    fn a_packet_of_more_than_one_fragment_is_reassembled() {
        let mut harness = Harness::new();
        let from = addr(CLIENT_ADDR);
        let mut client = harness.client_with_mtu(1, tunnel_addr(), 300);
        harness.connect(&mut client, from, b"FIRST");

        let payload: Vec<u8> = (0..1000u16).map(|i| i as u8).collect();
        let messages = client.send(&payload);
        assert_eq!(messages.len(), 4);
        for message in &messages[..3] {
            let action = harness.incoming(from, message).action;
            assert!(matches!(action, Ok(IncomingAction::Nothing)));
        }
        let incoming = harness.incoming(from, &messages[3]);
        assert!(matches!(incoming.action, Ok(IncomingAction::Forward)));
        assert_eq!(&incoming.buf[..], &payload[..]);
    }

    #[test]
    fn the_inbound_policy_drops_a_packet() {
        let mut harness = Harness::new();
        let from = addr(CLIENT_ADDR);
        let mut client = harness.client(1, tunnel_addr());
        harness.connect(&mut client, from, b"FIRST");

        harness.policy.allow.store(false, Ordering::Relaxed);
        let messages = client.send(&[0xCCu8; 100]);
        assert_eq!(messages.len(), 1);
        let action = harness.incoming(from, &messages[0]).action;
        assert!(
            matches!(action, Err(ServerError::PolicyDenied)),
            "the policy must drop the packet, got {action:?}"
        );
    }

    #[test]
    fn a_bad_data_message_keeps_the_tunnel() {
        let mut harness = Harness::new();
        let from = addr(CLIENT_ADDR);
        let mut client = harness.client(1, tunnel_addr());
        harness.connect(&mut client, from, b"FIRST");

        let mut data = client.send(b"CORRUPT").remove(0);
        let last = data.len() - 1;
        data[last] ^= 1;
        let action = harness.incoming(from, &data).action;
        assert!(matches!(
            action,
            Err(ServerError::Protocol(wgx_proto::Error::InvalidAeadTag))
        ));

        let mut unknown_index = client.send(b"INDEX").remove(0);
        unknown_index[4..8].copy_from_slice(&0xdead_beefu32.to_le_bytes());
        let action = harness.incoming(from, &unknown_index).action;
        assert!(matches!(action, Err(ServerError::NoTunnel)));

        let incoming = harness.incoming(from, &client.send(b"STILL").remove(0));
        assert!(matches!(incoming.action, Ok(IncomingAction::Forward)));
        assert_eq!(&incoming.buf[..], b"STILL");
    }

    /// The server takes the network address of each valid message as the
    /// address of the client.
    #[test]
    fn a_client_that_changes_its_address_gets_the_packets_at_the_new_address() {
        let mut harness = Harness::new();
        let mut client = harness.client(1, tunnel_addr());
        harness.connect(&mut client, addr(CLIENT_ADDR), b"FIRST");

        let new_addr = addr(OTHER_CLIENT_ADDR);
        let incoming = harness.incoming(new_addr, &client.send(b"MOVED").remove(0));
        assert!(matches!(incoming.action, Ok(IncomingAction::Forward)));

        let Outgoing { result, sent } = harness.outgoing(tunnel_addr(), b"BACK");
        assert!(result.is_ok());
        let [(to, message)] = &sent[..] else {
            panic!("expected one message, got {sent:?}");
        };
        assert_eq!(*to, new_addr);
        assert_eq!(client.recv(message).0.as_deref(), Some(&b"BACK"[..]));
    }

    // ## Packets to the client

    #[test]
    fn a_packet_to_the_client_arrives() {
        let mut harness = Harness::new();
        let from = addr(CLIENT_ADDR);
        let mut client = harness.client(1, tunnel_addr());
        harness.connect(&mut client, from, b"FIRST");

        let payload = vec![0xABu8; 200];
        let Outgoing { result, sent } = harness.outgoing(tunnel_addr(), &payload);
        assert!(result.is_ok());
        let [(to, message)] = &sent[..] else {
            panic!("expected one message, got {sent:?}");
        };
        assert_eq!(*to, from);
        assert_eq!(client.recv(message).0, Some(payload));
    }

    #[test]
    fn a_large_packet_to_the_client_goes_in_fragments() {
        let mut harness = Harness::new();
        let from = addr(CLIENT_ADDR);
        let mut client = harness.client(1, tunnel_addr());
        harness.connect(&mut client, from, b"FIRST");

        let payload: Vec<u8> = (0..4000u16).map(|i| i as u8).collect();
        let Outgoing { result, sent } = harness.outgoing(tunnel_addr(), &payload);
        assert!(result.is_ok());
        assert_eq!(sent.len(), 3);
        let received: Vec<_> = sent
            .iter()
            .filter_map(|(_, message)| client.recv(message).0)
            .collect();
        assert_eq!(received, vec![payload]);
    }

    #[test]
    fn outgoing_without_a_tunnel_fails() {
        let mut harness = Harness::new();
        let Outgoing { result, sent } = harness.outgoing(tunnel_addr(), &[1u8; 64]);
        assert!(matches!(result, Err(ServerError::NoTunnel)));
        assert!(sent.is_empty());
    }

    /// The server keeps the fragment of a packet when it holds no current
    /// session. After its answer to an initiation, the server waits
    /// [`REKEY_TIMEOUT`] for the confirmation of the client. Then it starts a
    /// handshake. A client of the current SDK answers with the response of
    /// 112 bytes.
    #[test]
    fn the_server_starts_a_handshake_without_a_session() {
        let mut harness = Harness::new();
        let from = addr(CLIENT_ADDR);
        let mut client = harness.client(1, tunnel_addr());

        // The first message of the client has not arrived yet, so the server
        // holds no current session.
        let _ = harness.establish(&mut client, from, b"FIRST");
        let Outgoing { result, sent } = harness.outgoing(tunnel_addr(), b"KEPT");
        assert!(result.is_ok());
        assert!(
            sent.is_empty(),
            "the server waits for the confirmation, got {sent:?}"
        );

        harness.now += REKEY_TIMEOUT;
        harness.server.update_timers(harness.now);
        let sent = harness.transmitted();
        let [(to, init)] = &sent[..] else {
            panic!("expected one handshake initiation, got {sent:?}");
        };
        assert_eq!(*to, from);
        assert_eq!(init.len(), 148);

        let (packet, replies) = client.recv(init);
        assert_eq!(packet, None);
        let [response] = &replies[..] else {
            panic!("expected one handshake response, got {replies:?}");
        };
        assert_eq!(response.len(), 112);
        let incoming = harness.incoming(from, response);
        assert!(matches!(incoming.action, Ok(IncomingAction::Reply)));
        assert_eq!(client.recv(&incoming.buf), (None, vec![]));

        let [(to, kept)] = &incoming.sent[..] else {
            panic!("expected the kept fragment, got {:?}", incoming.sent);
        };
        assert_eq!(*to, from);
        assert_eq!(client.recv(kept).0.as_deref(), Some(&b"KEPT"[..]));
    }

    /// Each answer of the server to an initiation starts a new wait of
    /// [`REKEY_TIMEOUT`] for the confirmation of the client. If the
    /// confirmation gets lost, a handshake of the server delivers the kept
    /// fragment.
    #[test]
    fn kept_fragments_go_out_after_lost_handshake_messages() {
        let mut harness = Harness::new();
        let from = addr(CLIENT_ADDR);
        let mut client = RawClient::new(1, harness.server_public);
        harness.authz.authorize(client.identity, tunnel_addr());

        // The response of the server gets lost.
        let incoming = harness.incoming(from, &client.initiate());
        assert!(matches!(incoming.action, Ok(IncomingAction::Reply)));
        let Outgoing { result, sent } = harness.outgoing(tunnel_addr(), b"KEPT");
        assert!(result.is_ok(), "expected a kept fragment, got {result:?}");
        assert!(
            sent.is_empty(),
            "the server waits for the confirmation, got {sent:?}"
        );

        // The client repeats its initiation. Its messages after the response
        // get lost.
        harness.now += REKEY_TIMEOUT;
        let incoming = harness.incoming(from, &client.initiate());
        assert!(matches!(incoming.action, Ok(IncomingAction::Reply)));
        assert!(
            incoming.sent.is_empty(),
            "the server waits again for the confirmation, got {:?}",
            incoming.sent
        );
        let _ = client.recv(&incoming.buf);

        harness.now += REKEY_TIMEOUT;
        harness.server.update_timers(harness.now);
        let sent = harness.transmitted();
        let [(to, init)] = &sent[..] else {
            panic!("expected a handshake initiation, got {sent:?}");
        };
        assert_eq!(*to, from);
        assert_eq!(init.len(), 148);
        let (_, replies) = client.recv(init);
        let [response] = &replies[..] else {
            panic!("expected one handshake response, got {replies:?}");
        };
        let incoming = harness.incoming(from, response);
        assert!(matches!(incoming.action, Ok(IncomingAction::Reply)));
        assert_eq!(client.recv(&incoming.buf).0.as_deref(), Some(&b""[..]));

        let [(to, kept)] = &incoming.sent[..] else {
            panic!("expected the kept fragment, got {:?}", incoming.sent);
        };
        assert_eq!(*to, from);
        let (frame, _) = client.recv(kept);
        let frame = frame.expect("the message carries a fragment");
        let frame = FragmentFrameRef::from_slice(&frame).expect("a fragment frame");
        assert!(frame.header.is_whole_packet());
        assert_eq!(frame.fragment, b"KEPT");
    }

    /// Fragments that wait for the session go out in their order. A full
    /// queue drops the fragment.
    #[test]
    fn fragments_wait_for_the_session_in_order() {
        let mut harness = Harness::new();
        let from = addr(CLIENT_ADDR);
        let mut client = harness.client(1, tunnel_addr());
        let replies = harness.establish(&mut client, from, b"FIRST");

        for index in 0..MAX_PENDING_FRAGMENTS as u16 {
            let Outgoing { result, .. } = harness.outgoing(tunnel_addr(), &index.to_be_bytes());
            assert!(result.is_ok());
        }
        let Outgoing { result, sent } = harness.outgoing(tunnel_addr(), b"FULL");
        assert!(matches!(result, Err(ServerError::QueueFull)));
        assert!(sent.is_empty());

        // The first message of the client confirms the session.
        let mut kept = Vec::new();
        for reply in replies {
            kept.extend(harness.incoming(from, &reply).sent);
        }
        let received: Vec<_> = kept
            .iter()
            .map(|(to, message)| {
                assert_eq!(*to, from);
                client.recv(message).0.expect("a packet")
            })
            .collect();
        let expected: Vec<_> = (0..MAX_PENDING_FRAGMENTS as u16)
            .map(|index| index.to_be_bytes().to_vec())
            .collect();
        assert_eq!(received, expected);
    }

    /// The budget of the server limits the fragments of all tunnels. A
    /// tunnel without room for the fragment still starts a handshake.
    #[test]
    fn a_full_budget_drops_the_fragment_but_starts_the_handshake() {
        // A kept fragment takes its full buffer from the budget.
        let mut harness = Harness::with_budget(MAX_DATAGRAM_LEN);
        let second_addr = addr(OTHER_CLIENT_ADDR);
        let mut first = harness.client(1, tunnel_addr());
        let mut second = harness.client(2, tunnel_addr2());
        let _ = harness.establish(&mut first, addr(CLIENT_ADDR), b"FIRST");
        let _ = harness.establish(&mut second, second_addr, b"SECOND");
        // After this time, the server no longer waits for the confirmation of
        // the clients, and it can start a handshake.
        harness.now += REKEY_TIMEOUT;

        let Outgoing { result, .. } = harness.outgoing(tunnel_addr(), b"KEPT");
        assert!(result.is_ok(), "expected a kept fragment, got {result:?}");

        let Outgoing { result, sent } = harness.outgoing(tunnel_addr2(), b"DROPPED");
        assert!(
            matches!(result, Err(ServerError::QueueFull)),
            "expected a dropped fragment, got {result:?}"
        );
        let [(to, init)] = &sent[..] else {
            panic!("expected one handshake initiation, got {sent:?}");
        };
        assert_eq!(*to, second_addr);
        assert_eq!(init.len(), 148);
        let (packet, replies) = second.recv(init);
        assert_eq!(packet, None);
        assert_eq!(replies.first().map(Vec::len), Some(112));
    }

    // ## Several clients

    /// Two different clients with different identities and different tunnel
    /// addresses can both complete a handshake against the same server without
    /// interfering.
    #[test]
    fn two_clients_with_distinct_identities_coexist() {
        let mut harness = Harness::new();
        let mut c1 = harness.client(1, tunnel_addr());
        let mut c2 = harness.client(2, tunnel_addr2());

        harness.connect(&mut c1, addr(CLIENT_ADDR), b"ONE");
        harness.connect(&mut c2, addr(OTHER_CLIENT_ADDR), b"TWO");

        for (taddr, client, netaddr) in [
            (tunnel_addr(), &mut c1, addr(CLIENT_ADDR)),
            (tunnel_addr2(), &mut c2, addr(OTHER_CLIENT_ADDR)),
        ] {
            let payload = vec![0xEEu8; 50];
            let Outgoing { result, sent } = harness.outgoing(taddr, &payload);
            assert!(result.is_ok());
            let [(to, message)] = &sent[..] else {
                panic!("expected one message for {taddr:?}, got {sent:?}");
            };
            assert_eq!(*to, netaddr);
            assert_eq!(client.recv(message).0, Some(payload));
        }
    }

    /// An identity whose tunnel address another tunnel holds gets no tunnel.
    #[test]
    fn a_second_identity_with_the_same_tunnel_address_gets_no_tunnel() {
        let mut harness = Harness::new();
        let mut first = harness.client(1, tunnel_addr());
        harness.connect(&mut first, addr(CLIENT_ADDR), b"ONE");

        let mut second = harness.client(2, tunnel_addr());
        let init = second.send(b"TWO").remove(0);
        let action = harness.incoming(addr(OTHER_CLIENT_ADDR), &init).action;
        assert!(matches!(action, Err(ServerError::AddressInUse)));
        assert_eq!(harness.server.active_tunnel_count(), 1);
    }

    // ## Timers

    /// A client that is removed from authz has its tunnel evicted on the next
    /// `update_timers` call.
    #[test]
    fn revoked_client_tunnel_is_removed_on_update_timers() {
        let mut harness = Harness::new();
        let mut client = harness.client(1, tunnel_addr());
        harness.connect(&mut client, addr(CLIENT_ADDR), b"FIRST");

        harness.authz.revoke(&client.identity);
        harness.server.update_timers(harness.now);
        assert_eq!(harness.server.active_tunnel_count(), 0);

        let Outgoing { result, sent } = harness.outgoing(tunnel_addr(), &[1u8; 64]);
        assert!(matches!(result, Err(ServerError::NoTunnel)));
        assert!(sent.is_empty());
    }

    /// The server repeats its handshake initiation after the rekey timeout,
    /// and `poll_transmit` gives the initiation out.
    #[test]
    fn update_timers_repeats_the_initiation_of_the_server() {
        let mut harness = Harness::new();
        let from = addr(CLIENT_ADDR);
        let mut client = harness.client(1, tunnel_addr());
        let _ = harness.establish(&mut client, from, b"FIRST");
        let Outgoing { result, .. } = harness.outgoing(tunnel_addr(), b"KEPT");
        assert!(result.is_ok());

        // The server waits for the confirmation of the client, and then it
        // starts a handshake.
        harness.now += REKEY_TIMEOUT;
        harness.server.update_timers(harness.now);
        let sent = harness.transmitted();
        let [(_, first)] = &sent[..] else {
            panic!("expected one handshake initiation, got {sent:?}");
        };

        harness.now += REKEY_TIMEOUT + Duration::from_secs(1);
        harness.server.update_timers(harness.now);
        let sent = harness.transmitted();
        let [(to, repeated)] = &sent[..] else {
            panic!("expected one handshake initiation, got {sent:?}");
        };
        assert_eq!(*to, from);
        assert_eq!(repeated.len(), 148);
        assert_ne!(repeated, first);
    }

    #[test]
    fn update_timers_on_an_empty_server_sends_nothing() {
        let mut harness = Harness::new();
        harness.server.update_timers(harness.now);
        assert!(harness.transmitted().is_empty());
    }

    #[test]
    fn a_tunnel_without_traffic_expires() {
        let mut harness = Harness::new();
        let mut client = harness.client(1, tunnel_addr());
        harness.connect(&mut client, addr(CLIENT_ADDR), b"FIRST");

        harness.server.update_timers(harness.now);
        assert_eq!(harness.server.active_tunnel_count(), 1);

        harness.now += REJECT_AFTER_TIME * 3 + Duration::from_secs(1);
        harness.server.update_timers(harness.now);
        assert_eq!(harness.server.active_tunnel_count(), 0);
    }
}
