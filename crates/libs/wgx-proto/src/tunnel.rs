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
//
// This file incorporates code from mullvad/gotatun, at the v0.2.0 tag that
// ana-gotatun forked from:
// https://github.com/mullvad/gotatun/blob/67de7d50fa9d6b83e64c6cee279b856f874c7f49
// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// Copyright (c) 2025 Mullvad VPN.
// SPDX-License-Identifier: BSD-3-Clause
//
// A "BEGIN gotatun verbatim" marker names the code that comes from gotatun
// without a change, and the permalink on the next line points at the lines it
// comes from. Everything outside such a pair is the code of this crate.
// This module holds no verbatim region. It is the sans-io façade of this
// crate, which gotatun has no counterpart for.

//! The state machine of one tunnel.

use std::{
    net::SocketAddr,
    time::{Duration, Instant, SystemTime},
};

use x25519_dalek::PublicKey;
use zerocopy::IntoBytes;

use crate::{
    error::Error,
    handshake::{Handshake, StaticKeypair},
    session::Session,
    timers::{REKEY_TIMEOUT, TimerDecision, TimerName, Timers},
    wire::{DataHeader, HandshakeInit, Message, WireSocketAddr, parse},
};

/// The number of sessions that a tunnel keeps. The protocol needs three, and a
/// power of two keeps the index arithmetic cheap.
pub(crate) const N_SESSIONS: usize = 8;

/// The offset at which the payload of a data message starts.
///
/// A caller writes the payload that [`TunnelState::send_to_net`] encrypts at
/// this offset, and reads the payload that [`TunnelState::recv_from_net`]
/// decrypted at the same offset.
pub const PAYLOAD_OFFSET: usize = DataHeader::LEN;

/// The number of bytes that a data message adds to the payload.
pub const DATA_OVERHEAD: usize = crate::wire::Data::OVERHEAD;

/// The maximum length of a payload, in bytes. The data message of a longer
/// payload does not fit into the `u16` length of [`SendAction::Send`].
pub const MAX_PAYLOAD_LEN: usize = u16::MAX as usize - DATA_OVERHEAD;

/// The configuration of one tunnel.
pub struct TunnelConfig {
    /// The static key pair of this peer.
    pub static_keypair: StaticKeypair,
    /// The static public key of the remote peer.
    pub peer_static_public: PublicKey,
    /// The optional pre-shared key that both peers hold.
    pub preshared_key: Option<[u8; 32]>,
    /// The socket address of the remote peer, as this peer observes it.
    ///
    /// With an address, a handshake response carries it, so the remote peer
    /// learns the address that this peer sees. `None` keeps the response in
    /// the form of WireGuard, which makes the tunnel compatible with a
    /// WireGuard peer, until [`TunnelState::set_peer_sockaddr`] gives the
    /// tunnel an address. See [`TunnelState`].
    pub peer_sockaddr: Option<SocketAddr>,
    /// The index of this tunnel. The peer writes it into the upper 24 bits of
    /// every session index, so one peer can hold 16M tunnels that no index
    /// collides in.
    pub index: u32,
    /// The period at which this peer sends a keepalive, even when it has no
    /// data to send. A peer behind a NAT needs it to keep the mapping.
    pub persistent_keepalive: Option<u16>,
}

/// The action that [`TunnelState::recv_from_net`] asks the caller to take.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RecvAction {
    /// The message needed no action.
    Nothing,
    /// The buffer holds the payload of the peer at `offset`, for `len` bytes.
    Data {
        /// The offset of the payload in the buffer.
        offset: u16,
        /// The length of the payload, in bytes.
        len: u16,
    },
    /// The first `len` bytes of the buffer hold a message for the peer.
    Send {
        /// The length of the message, in bytes.
        len: u16,
    },
}

/// The action that [`TunnelState::send_to_net`] asks the caller to take.
///
/// After [`SendAction::Handshake`] and [`SendAction::Wait`], the buffer still
/// holds the payload. The caller keeps the payload until the tunnel holds a
/// session, or it drops the payload.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SendAction<'a> {
    /// The first `len` bytes of the buffer hold the data message for the peer.
    Send {
        /// The length of the message, in bytes.
        len: u16,
    },
    /// The tunnel holds no session, and it started a handshake.
    Handshake {
        /// The handshake initiation for the peer. The tunnel holds the bytes,
        /// because the buffer holds the payload.
        initiation: &'a [u8],
    },
    /// The tunnel holds no session, and it starts no handshake now: a
    /// handshake is already in flight, or the tunnel answered an initiation of
    /// the peer less than [`REKEY_TIMEOUT`] ago.
    ///
    /// [`TunnelState::update_timers`] starts a new handshake if the handshake
    /// in flight gets no answer, or if the peer does not confirm the session of
    /// its initiation.
    Wait,
}

/// The action that [`TunnelState::update_timers`] asks the caller to take.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TimerAction {
    /// The tunnel has nothing to do.
    Nothing,
    /// The first `len` bytes of the buffer hold a message for the peer: a
    /// keepalive or a handshake initiation.
    Send {
        /// The length of the message, in bytes.
        len: u16,
    },
}

/// The state machine of one point-to-point tunnel.
///
/// The tunnel reads no clock and owns no buffer. Every method takes the
/// current time and the buffer that holds the message.
///
/// # Compatibility with WireGuard
///
/// Without [`TunnelConfig::peer_sockaddr`], the tunnel speaks the protocol of
/// WireGuard, so it can carry a tunnel with a WireGuard peer. With an address,
/// the handshake response that this tunnel sends carries that address, and
/// only a peer of this protocol reads it. The tunnel takes either form of the
/// response whatever it holds itself, so an initiator needs no configuration
/// to match the responder.
///
/// # How to use
///
/// The tunnel decides when it starts a handshake. The caller sends each
/// message that a method returns, and it calls [`TunnelState::update_timers`]
/// at the period that the method names.
///
/// If the caller does not send a message, the protocol recovers as from a loss
/// in the network.
///
/// ```text
/// let mut tunnel = TunnelState::new(config, Instant::now(), SystemTime::now());
/// loop {
///   select {
///     len = socket.recv(&mut buffer) => {
///       match tunnel.recv_from_net(Instant::now(), &mut buffer[..len])? {
///         RecvAction::Data { offset, len } => deliver(&buffer[offset..offset + len]),
///         RecvAction::Send { len } => socket.send(&buffer[..len]),
///         RecvAction::Nothing => {}
///       }
///     }
///     payload = application.recv(&mut buffer[PAYLOAD_OFFSET..]) => {
///       match tunnel.send_to_net(Instant::now(), &mut buffer, payload.len())? {
///         SendAction::Send { len } => socket.send(&buffer[..len]),
///         SendAction::Handshake { initiation } => {
///           socket.send(initiation);
///           queue(payload)
///         }
///         SendAction::Wait => queue(payload),
///       }
///     }
///     _ = tick(250ms) => {
///       if let TimerAction::Send { len } = tunnel.update_timers(Instant::now(), &mut buffer)? {
///         socket.send(&buffer[..len])
///       }
///     }
///   }
/// }
/// ```
pub struct TunnelState {
    handshake: Handshake,
    /// The sessions, indexed by the session index modulo [`N_SESSIONS`].
    sessions: [Option<Session>; N_SESSIONS],
    /// The index of the session that the tunnel sends on, if it has one.
    current: Option<usize>,
    /// The time at which the tunnel last answered an initiation of the peer.
    time_response_sent: Option<Instant>,
    /// True if [`TunnelState::send_to_net`] found no session for a payload,
    /// and the tunnel has held no session since.
    payload_waits: bool,
    timers: Timers,
    /// The last initiation that the tunnel wrote. [`SendAction::Handshake`]
    /// borrows it, because the buffer of the caller still holds the payload.
    initiation: HandshakeInit,
}

impl TunnelState {
    /// Builds a tunnel.
    ///
    /// `now` is the monotonic clock. `wall_clock` seeds the timestamp of the
    /// handshake, which protects the remote peer against a replay across a
    /// restart of this peer.
    #[must_use]
    pub fn new(config: TunnelConfig, now: Instant, wall_clock: SystemTime) -> Self {
        Self {
            handshake: Handshake::new(
                config.static_keypair,
                config.peer_static_public,
                config.preshared_key,
                config.index,
                config.peer_sockaddr.map(WireSocketAddr::from),
                now,
                wall_clock,
            ),
            sessions: Default::default(),
            current: None,
            time_response_sent: None,
            payload_waits: false,
            timers: Timers::new(config.persistent_keepalive, now),
            initiation: HandshakeInit::new(),
        }
    }

    /// Returns the static public key of the remote peer.
    #[must_use]
    pub fn peer_static_public(&self) -> &PublicKey {
        self.handshake.peer_static_public()
    }

    /// Returns the socket address of this peer, as the remote peer observed it
    /// during the last handshake that this peer initiated.
    ///
    /// The address is the answer of the remote peer to the question that a
    /// STUN request asks. It stays `None` while the remote peer answers in
    /// the form of WireGuard, which carries no address.
    #[must_use]
    pub fn observed_sockaddr(&self) -> Option<SocketAddr> {
        self.handshake
            .observed_sockaddr()
            .and_then(|addr| SocketAddr::try_from(addr).ok())
    }

    /// Sets the socket address of the remote peer that the next handshake
    /// response carries.
    ///
    /// A tunnel that [`TunnelConfig::peer_sockaddr`] left unset answers in
    /// the form of WireGuard until this call. There is no way back: a peer
    /// that learns the address of its remote peer does not lose it again.
    pub fn set_peer_sockaddr(&mut self, peer_sockaddr: SocketAddr) {
        self.handshake
            .set_peer_sockaddr(WireSocketAddr::from(peer_sockaddr));
    }

    /// Returns the period of the persistent keepalive.
    #[must_use]
    pub fn persistent_keepalive(&self) -> Option<u16> {
        self.timers.persistent_keepalive()
    }

    /// Sets the period of the persistent keepalive.
    pub fn set_persistent_keepalive(&mut self, seconds: Option<u16>) {
        self.timers.set_persistent_keepalive(seconds);
    }

    /// Returns true if the tunnel gave up. The caller must discard it.
    #[must_use]
    pub fn is_expired(&self) -> bool {
        self.handshake.is_expired()
    }

    /// Returns the age of the current session, if the tunnel holds one.
    #[must_use]
    pub fn time_since_last_handshake(&self, now: Instant) -> Option<Duration> {
        self.current_session()
            .map(|_| self.timers.time_since_last_handshake(now))
    }

    /// Returns the time since the tunnel last answered an initiation of the
    /// peer, if it ever answered one. Each answer starts the time again.
    #[must_use]
    pub fn time_since_last_response(&self, now: Instant) -> Option<Duration> {
        self.time_response_sent
            .map(|sent| now.saturating_duration_since(sent))
    }

    /// Handles a message that arrived from the network.
    ///
    /// `buffer` holds exactly the message. The method decrypts in the buffer,
    /// and it writes a message for the peer into the same buffer.
    pub fn recv_from_net(&mut self, now: Instant, buffer: &mut [u8]) -> Result<RecvAction, Error> {
        match parse(buffer)? {
            Message::HandshakeInit(init) => {
                self.handshake.consume_initiation(init)?;
                self.handle_initiation(now, buffer)
            }
            Message::HandshakeResp(resp) => {
                let session = self.handshake.consume_response(resp)?;
                self.handle_response(now, session, buffer)
            }
            Message::Data(data) => {
                let session_idx = data.header.receiver_idx.get() as usize;
                let session = self.sessions[session_idx % N_SESSIONS]
                    .as_mut()
                    .ok_or(Error::NoCurrentSession)?;
                let len = session.decrypt(data)?;

                self.set_current_session(session_idx);
                self.timers.tick(TimerName::TimeLastPacketReceived, now);
                if len > 0 {
                    self.timers.tick(TimerName::TimeLastDataPacketReceived, now);
                }

                Ok(RecvAction::Data {
                    offset: PAYLOAD_OFFSET as u16,
                    len: u16::try_from(len).map_err(|_| Error::IncorrectPacketLength)?,
                })
            }
            // A cookie reply carries no payload and asks for no answer. It
            // keys `mac2` of the next handshake, which the retransmission
            // timer sends.
            Message::CookieReply(reply) => {
                self.handshake.consume_cookie_reply(reply, now)?;
                Ok(RecvAction::Nothing)
            }
        }
    }

    /// Answers a handshake initiation that the handshake already consumed.
    fn handle_initiation(&mut self, now: Instant, buffer: &mut [u8]) -> Result<RecvAction, Error> {
        let (len, session) = self.handshake.format_response(buffer)?;

        let index = session.local_index();
        self.sessions[index % N_SESSIONS] = Some(session);

        self.timers.tick(TimerName::TimeLastPacketReceived, now);
        self.timers.tick(TimerName::TimeLastPacketSent, now);
        // This peer responded, so it is not the initiator of the session.
        self.timers.tick_session_established(false, index, now);
        self.time_response_sent = Some(now);

        Ok(RecvAction::Send { len: len as u16 })
    }

    /// Completes a handshake that this peer initiated, and answers with a
    /// keepalive.
    ///
    /// The keepalive tells the responder that the session works, which lets
    /// the responder send data on it.
    fn handle_response(
        &mut self,
        now: Instant,
        mut session: Session,
        buffer: &mut [u8],
    ) -> Result<RecvAction, Error> {
        let len = session.encrypt(buffer, 0)?;

        let index = session.local_index();
        self.sessions[index % N_SESSIONS] = Some(session);

        self.timers.tick(TimerName::TimeLastPacketReceived, now);
        self.timers.tick(TimerName::TimeLastPacketSent, now);
        // This peer sent the initiation, so it is the initiator of the
        // session. Only the initiator starts the next handshake.
        self.timers.tick_session_established(true, index, now);
        self.set_current_session(index);

        Ok(RecvAction::Send { len: len as u16 })
    }

    /// Encrypts the payload that sits at [`PAYLOAD_OFFSET`] of `buffer`.
    ///
    /// `buffer` must hold `PAYLOAD_OFFSET + payload_len + 16` bytes. The
    /// method leaves the buffer unchanged if the tunnel holds no session.
    ///
    /// A session that the tunnel made as the responder carries data only
    /// after the first message of the initiator on it. Until then, the method
    /// returns [`SendAction::Handshake`] or [`SendAction::Wait`].
    ///
    /// Returns [`Error::IncorrectPacketLength`] if `payload_len` is greater
    /// than [`MAX_PAYLOAD_LEN`], also if the tunnel holds no session, so that
    /// the caller keeps no payload that the tunnel cannot send. Returns
    /// [`Error::ConnectionExpired`] if the tunnel expired.
    pub fn send_to_net(
        &mut self,
        now: Instant,
        buffer: &mut [u8],
        payload_len: u16,
    ) -> Result<SendAction<'_>, Error> {
        if usize::from(payload_len) > MAX_PAYLOAD_LEN {
            return Err(Error::IncorrectPacketLength);
        }

        let Some(session) = self.current_session_mut() else {
            // The payload waits for a session. If the tunnel may not start the
            // handshake now, `update_timers` starts it later.
            self.payload_waits = true;
            if !self.may_initiate(now) {
                return Ok(SendAction::Wait);
            }
            let initiation = self.initiate_session(now)?;
            return Ok(SendAction::Handshake { initiation });
        };

        let len = session.encrypt(buffer, usize::from(payload_len))?;

        self.timers.tick(TimerName::TimeLastPacketSent, now);
        if payload_len > 0 {
            self.timers.tick(TimerName::TimeLastDataPacketSent, now);
        }

        Ok(SendAction::Send {
            len: u16::try_from(len).map_err(|_| Error::IncorrectPacketLength)?,
        })
    }

    /// Drives the timers of the tunnel.
    ///
    /// The caller must call this at a period that is shorter than
    /// [`REKEY_TIMEOUT`]. The method writes a keepalive or a handshake
    /// initiation into `buffer` when it returns [`TimerAction::Send`].
    ///
    /// Returns [`Error::BufferTooSmall`] if `buffer` is shorter than a
    /// handshake initiation ([`HandshakeInit::LEN`]).
    pub fn update_timers(&mut self, now: Instant, buffer: &mut [u8]) -> Result<TimerAction, Error> {
        if buffer.len() < HandshakeInit::LEN {
            return Err(Error::BufferTooSmall);
        }
        if self.handshake.is_expired() {
            return Err(Error::ConnectionExpired);
        }

        self.handshake.expire_cookie(now);

        for index in 0..N_SESSIONS {
            if self.sessions[index].is_some() && self.timers.expire_session(index, now) {
                self.sessions[index] = None;
            }
        }

        // The protocol zeroes every key after three reject times without a new
        // handshake.
        if self.timers.is_connection_expired(now) {
            self.expire();
            return Err(Error::ConnectionExpired);
        }

        // A peer stops to retry a handshake after the attempt time.
        if self.handshake.time_init_sent().is_some()
            && self.timers.is_handshake_attempt_expired(now)
        {
            self.expire();
            return Err(Error::ConnectionExpired);
        }

        // A waiting payload starts a handshake as soon as the tunnel may start
        // one. The timers know nothing of payloads.
        let decision = if self.payload_waits && self.may_initiate(now) {
            TimerDecision::Handshake
        } else {
            self.timers.decide(now, self.handshake.time_init_sent())
        };

        let action = match decision {
            TimerDecision::Nothing => TimerAction::Nothing,
            TimerDecision::Handshake => write_initiation(self, now, buffer)?,
            TimerDecision::Keepalive => {
                let may_initiate = self.may_initiate(now);
                match self.current_session_mut() {
                    Some(session) => {
                        let len = session.encrypt(buffer, 0)?;
                        self.timers.tick(TimerName::TimeLastPacketSent, now);
                        TimerAction::Send { len: len as u16 }
                    }
                    // A peer behind a NAT needs the keepalive to keep the
                    // mapping, so it starts a handshake for a new session.
                    None if may_initiate => write_initiation(self, now, buffer)?,
                    None => TimerAction::Nothing,
                }
            }
        };
        return Ok(action);

        /// Starts a handshake, and writes the initiation into `buffer`.
        fn write_initiation(
            tunnel: &mut TunnelState,
            now: Instant,
            buffer: &mut [u8],
        ) -> Result<TimerAction, Error> {
            let initiation = tunnel.initiate_session(now)?;
            buffer[..initiation.len()].copy_from_slice(initiation);
            Ok(TimerAction::Send {
                len: initiation.len() as u16,
            })
        }
    }

    /// Starts a handshake, and returns the initiation to send.
    ///
    /// The returned slice borrows the tunnel, so the bytes belong to this call
    /// and to no other.
    ///
    /// The call always starts a handshake, even while one is in flight, which
    /// is what a timeout of an initiation needs.
    pub(crate) fn initiate_session(&mut self, now: Instant) -> Result<&[u8], Error> {
        if self.handshake.is_expired() {
            return Err(Error::ConnectionExpired);
        }

        let starting_new_handshake = !self.handshake.is_in_progress();

        self.handshake
            .format_initiation(now, self.initiation.as_mut_bytes())?;

        if starting_new_handshake {
            self.timers.tick(TimerName::TimeLastHandshakeStarted, now);
        }
        self.timers.tick(TimerName::TimeLastPacketSent, now);

        Ok(self.initiation.as_bytes())
    }

    /// Discards every key of the tunnel, and forgets the waiting payload.
    fn expire(&mut self) {
        self.payload_waits = false;
        self.handshake.set_expired();
        for session in &mut self.sessions {
            *session = None;
        }
    }

    /// Returns true if the tunnel may start a handshake for a payload or a
    /// keepalive.
    ///
    /// The tunnel waits while a handshake is in flight. It also waits for
    /// [`REKEY_TIMEOUT`] after it answered an initiation of the peer: the
    /// first message of the peer then confirms the new session, and a new
    /// initiation would replace the initiation of this tunnel that the peer
    /// can still answer. Two peers whose initiations cross would otherwise
    /// start new handshakes without end.
    fn may_initiate(&self, now: Instant) -> bool {
        !self.handshake.is_in_progress()
            && self
                .time_response_sent
                .is_none_or(|sent| now.saturating_duration_since(sent) >= REKEY_TIMEOUT)
    }

    /// Returns the session that the tunnel sends on.
    ///
    /// The slot of the current index can hold the session of another index.
    /// That session is not current.
    fn current_session(&self) -> Option<&Session> {
        let current = self.current?;
        self.sessions[current % N_SESSIONS]
            .as_ref()
            .filter(|session| session.local_index() == current)
    }

    fn current_session_mut(&mut self) -> Option<&mut Session> {
        let current = self.current?;
        self.sessions[current % N_SESSIONS]
            .as_mut()
            .filter(|session| session.local_index() == current)
    }

    /// Moves the tunnel onto a newer session, if `new_idx` names one.
    fn set_current_session(&mut self, new_idx: usize) {
        // After this call the tunnel holds a session, so a waiting payload
        // needs no handshake.
        self.payload_waits = false;

        let Some(cur_idx) = self.current else {
            self.current = Some(new_idx);
            return;
        };
        if cur_idx == new_idx {
            return;
        }
        if self.current_session().is_none()
            || self.timers.session_time(new_idx) >= self.timers.session_time(cur_idx)
        {
            self.current = Some(new_idx);
        }
    }
}
