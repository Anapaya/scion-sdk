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

//! A tunnel that keeps the payloads of the caller while it holds no session.
//!
//! [`TunnelState`] keeps no payload. A caller that sends before a handshake
//! completes must keep the payloads. When the session exists, the caller must
//! send them in their order. [`QueuedTunnel`] does this for payloads in a
//! [`PacketBuf`]. It takes the buffer of each payload, and it gives the buffer
//! back as the data message.
//!
//! # When to use
//!
//! A tunnel holds no session before its first handshake completes, and after
//! its session expires. During a rekey, a peer sends on the old session until
//! the new session works.
//!
//! A responder sends on a new session only after the first message of the
//! initiator on it. So a new tunnel of a responder holds no session until that
//! message arrives.
//!
//! If the caller cannot return an error to the sender of a payload, use
//! [`QueuedTunnel`]. An example is a server that forwards packets from the
//! network to its peers.
//!
//! If the caller can return an error to the application, use [`TunnelState`]
//! directly. After [`SendAction::Handshake`] or [`SendAction::Wait`], the
//! caller returns a transient error.
//!
//! # Limits
//!
//! A tunnel keeps at most the `max_payloads` payloads that its caller sets in
//! [`QueuedTunnel::new`]. A [`PendingBudget`] also limits the bytes that a
//! group of tunnels keeps together.
//!
//! The data messages that wait for [`QueuedTunnel::poll_transmit`] have no
//! limit of their own. With a caller that follows the contract of
//! [`QueuedTunnel`], at most `max_payloads + 1` of them wait at the same time.
//!
//! # Memory
//!
//! A tunnel holds [`PacketBuf`] values in two queues:
//!
//! - The *pending queue* holds the kept payloads. It fills only while the tunnel holds no session.
//! - The *ready queue* holds the data messages until [`QueuedTunnel::poll_transmit`] gives them
//!   out. With a session, it holds one message after each [`QueuedTunnel::send`]. When a handshake
//!   completes, it takes all payloads of the pending queue at once.
//!
//! A new tunnel allocates no room in the queues. A queue allocates on its first
//! entry and grows when it is full.
//!
//! A queue does not give the room back, so after a burst a tunnel keeps that
//! room until the tunnel drops. The budget does not count the room.
//!
//! The room holds no packet data, because each buffer goes back to its pool
//! when the caller drops the data message.
//!
//! # Buffer layout
//!
//! A payload is the packet of a [`PacketBuf`], with at least [`HEADROOM`] bytes
//! of headroom and [`TAILROOM`] bytes of tailroom. The tunnel encrypts the
//! payload in place. It writes the header of the data message into the
//! headroom and the tag into the tailroom. After the encryption, the packet is
//! the data message.

use std::{
    collections::VecDeque,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Instant,
};

use scion_sdk_buffer_pool::PacketBuf;

use crate::{
    DATA_OVERHEAD, Error, MAX_PAYLOAD_LEN, PAYLOAD_OFFSET, RecvAction, SendAction, TimerAction,
    TunnelState, wire::HandshakeInit,
};

/// The number of bytes of headroom that the encryption of a payload in place
/// needs.
pub const HEADROOM: usize = PAYLOAD_OFFSET;

/// The number of bytes of tailroom that the encryption of a payload in place
/// needs.
pub const TAILROOM: usize = DATA_OVERHEAD - PAYLOAD_OFFSET;

/// A tunnel around a [`TunnelState`] that keeps the payloads of the caller
/// while the tunnel holds no session.
///
/// [`QueuedTunnel::send`], [`QueuedTunnel::recv_from_net`] and
/// [`QueuedTunnel::update_timers`] keep each message for the peer in the
/// tunnel, and [`QueuedTunnel::poll_transmit`] gives the messages out. After
/// each of these calls, also after an error, the caller must call
/// `poll_transmit` until it returns `None`. Else a later control message
/// replaces a waiting one, and the waiting data messages have no limit. Only
/// the answer to a message from the peer stays in the buffer of
/// `recv_from_net`, as [`RecvAction::Send`] says.
pub struct QueuedTunnel {
    state: TunnelState,
    pending: Pending,
    /// The data messages that wait for [`QueuedTunnel::poll_transmit`], oldest
    /// first.
    ready: VecDeque<PacketBuf>,
    control: Control,
}

impl QueuedTunnel {
    /// Returns a tunnel around `state` that keeps no payload yet.
    ///
    /// Without a session, the tunnel keeps at most `max_payloads` payloads,
    /// and only while `budget` has room for them.
    ///
    /// Queue room costs ~48 bytes per entry, on top of the buffer of a payload.
    #[must_use]
    pub fn new(state: TunnelState, max_payloads: usize, budget: PendingBudget) -> Self {
        // The queues start without room, because room for `max_payloads`
        // entries in each tunnel adds up on a server with many tunnels.
        Self {
            state,
            pending: Pending {
                payloads: VecDeque::new(),
                max_payloads,
                budget,
            },
            ready: VecDeque::new(),
            control: Control {
                buf: [0; HandshakeInit::LEN],
                len: 0,
            },
        }
    }

    /// Returns the state machine of the tunnel.
    #[must_use]
    pub fn state(&self) -> &TunnelState {
        &self.state
    }

    /// Handles a message from the peer, as [`TunnelState::recv_from_net`]
    /// does. The answer to the message stays in `buffer`.
    ///
    /// A message from the peer can give the tunnel its session. The tunnel
    /// then encrypts the kept payloads, oldest first, and the data messages
    /// wait for [`QueuedTunnel::poll_transmit`].
    pub fn recv_from_net(&mut self, now: Instant, buffer: &mut [u8]) -> Result<RecvAction, Error> {
        let action = self.state.recv_from_net(now, buffer);
        // `flush` fails only for an expired tunnel, and `update_timers`
        // reports the expiry.
        let _ = self.flush(now);
        action
    }

    /// Encrypts the payload in `buf` in place, or keeps it until the tunnel
    /// holds a session.
    ///
    /// The packet of `buf` is the payload. It has at most [`MAX_PAYLOAD_LEN`]
    /// bytes, with at least [`HEADROOM`] bytes of headroom and [`TAILROOM`]
    /// bytes of tailroom.
    ///
    /// The data message waits for [`QueuedTunnel::poll_transmit`]. While the
    /// tunnel keeps payloads, a new payload goes behind them, so the payloads
    /// go out in their order. If [`TunnelState::send_to_net`] starts a
    /// handshake, the initiation waits for [`QueuedTunnel::poll_transmit`],
    /// also if the tunnel cannot keep the payload.
    ///
    /// Returns [`Error::QueueFull`] if the tunnel cannot keep the payload,
    /// [`Error::IncorrectPacketLength`] if the payload is too long,
    /// [`Error::BufferTooSmall`] if the headroom or the tailroom is too
    /// small, and [`Error::ConnectionExpired`] if the tunnel expired. After an
    /// error, the tunnel drops the payload.
    pub fn send(&mut self, now: Instant, mut buf: PacketBuf) -> Result<(), Error> {
        check_room(&buf)?;
        self.flush(now)?;
        if self.pending.is_empty() {
            match seal(&mut self.state, now, &mut buf)? {
                SendAction::Send { .. } => {
                    self.ready.push_back(buf);
                    return Ok(());
                }
                SendAction::Handshake { initiation } => self.control.keep(initiation),
                SendAction::Wait => {}
            }
        }
        self.pending.keep(buf)
    }

    /// Drives the timers of the tunnel. A keepalive or a handshake initiation
    /// then waits for [`QueuedTunnel::poll_transmit`].
    ///
    /// See [`TunnelState::update_timers`] for the period of the calls. With
    /// [`Error::ConnectionExpired`], the tunnel drops its kept payloads and
    /// gives their bytes back to the budget.
    pub fn update_timers(&mut self, now: Instant) -> Result<(), Error> {
        let action = match self.state.update_timers(now, &mut self.control.buf) {
            Ok(action) => action,
            Err(err) => {
                if err == Error::ConnectionExpired {
                    self.pending.clear();
                }
                return Err(err);
            }
        };
        if let TimerAction::Send { len } = action {
            self.control.len = usize::from(len);
        }
        self.flush(now)
    }

    /// Returns the next message for the peer: a handshake initiation, a
    /// keepalive, or a data message. A message that the caller drops is lost.
    #[must_use]
    pub fn poll_transmit(&mut self) -> Option<Transmit<'_>> {
        if self.control.len > 0 {
            let len = std::mem::take(&mut self.control.len);
            return Some(Transmit::Control(&self.control.buf[..len]));
        }
        self.ready.pop_front().map(Transmit::Data)
    }

    /// Encrypts the kept payloads while the tunnel holds a session. If
    /// [`TunnelState::send_to_net`] starts a handshake for the oldest payload,
    /// the initiation waits for [`QueuedTunnel::poll_transmit`].
    fn flush(&mut self, now: Instant) -> Result<(), Error> {
        while let Some(oldest) = self.pending.front_mut() {
            match seal(&mut self.state, now, oldest) {
                Ok(SendAction::Send { .. }) => {
                    if let Some(message) = self.pending.take_oldest() {
                        self.ready.push_back(message);
                    }
                }
                Ok(SendAction::Handshake { initiation }) => {
                    self.control.keep(initiation);
                    return Ok(());
                }
                Ok(SendAction::Wait) => return Ok(()),
                Err(Error::ConnectionExpired) => return Err(Error::ConnectionExpired),
                // `send` checked the length, the headroom and the tailroom, so
                // this does not occur.
                Err(_) => drop(self.pending.take_oldest()),
            }
        }
        Ok(())
    }
}

/// A message that [`QueuedTunnel::poll_transmit`] gives to the caller to send
/// to the peer.
#[derive(Debug)]
#[non_exhaustive]
pub enum Transmit<'a> {
    /// A data message.
    Data(PacketBuf),
    /// A handshake initiation or a keepalive.
    Control(&'a [u8]),
}

/// A limit of the bytes that a group of [`QueuedTunnel`]s keeps together
/// while the tunnels hold no session.
///
/// The `max_payloads` of [`QueuedTunnel::new`] stops one tunnel from keeping
/// too much, but it does not limit the sum. A server with many tunnels that
/// wait for a handshake at the same time could keep a large amount of memory.
/// The budget limits this sum. A server makes one budget and gives a clone to
/// each of its tunnels. The clones share one count, also across threads.
///
/// A tunnel takes the full buffer of a payload (headroom, packet and tailroom)
/// from the budget when it keeps the payload, because the buffer holds that
/// memory also for a short packet. It gives the bytes back when it encrypts or
/// drops the payload. If the budget has no room, [`QueuedTunnel::send`]
/// returns [`Error::QueueFull`], but the tunnel still starts a handshake. The
/// budget does not apply to a tunnel that holds a session.
#[derive(Debug, Clone)]
pub struct PendingBudget {
    inner: Arc<BudgetState>,
}

impl PendingBudget {
    /// Returns a budget of `max_bytes` bytes.
    #[must_use]
    pub fn new(max_bytes: usize) -> Self {
        Self {
            inner: Arc::new(BudgetState {
                max_bytes,
                used_bytes: AtomicUsize::new(0),
            }),
        }
    }

    /// Returns the number of bytes that the tunnels of the budget keep.
    #[must_use]
    pub fn used_bytes(&self) -> usize {
        self.inner.used_bytes.load(Ordering::Relaxed)
    }

    /// Takes `bytes` from the budget. Returns false if the budget has not
    /// enough room.
    fn try_take(&self, bytes: usize) -> bool {
        self.inner
            .used_bytes
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                used.checked_add(bytes)
                    .filter(|&used| used <= self.inner.max_bytes)
            })
            .is_ok()
    }

    /// Gives `bytes` back to the budget.
    fn release(&self, bytes: usize) {
        self.inner.used_bytes.fetch_sub(bytes, Ordering::Relaxed);
    }
}

#[derive(Debug)]
struct BudgetState {
    max_bytes: usize,
    used_bytes: AtomicUsize,
}

/// The payloads that a tunnel keeps, oldest first.
struct Pending {
    payloads: VecDeque<PacketBuf>,
    max_payloads: usize,
    budget: PendingBudget,
}

impl Pending {
    fn is_empty(&self) -> bool {
        self.payloads.is_empty()
    }

    fn front_mut(&mut self) -> Option<&mut PacketBuf> {
        self.payloads.front_mut()
    }

    /// Keeps `buf` behind the other payloads. Returns [`Error::QueueFull`] if
    /// the tunnel already keeps `max_payloads` payloads or if the budget has no
    /// room.
    fn keep(&mut self, buf: PacketBuf) -> Result<(), Error> {
        if self.payloads.len() >= self.max_payloads || !self.budget.try_take(buffer_len(&buf)) {
            return Err(Error::QueueFull);
        }
        self.payloads.push_back(buf);
        Ok(())
    }

    /// Takes the oldest payload out, and gives its bytes back to the budget.
    fn take_oldest(&mut self) -> Option<PacketBuf> {
        let oldest = self.payloads.pop_front()?;
        self.budget.release(buffer_len(&oldest));
        Some(oldest)
    }

    /// Drops every kept payload, and gives their bytes back to the budget.
    fn clear(&mut self) {
        while self.take_oldest().is_some() {}
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        self.budget
            .release(self.payloads.iter().map(buffer_len).sum());
    }
}

/// A handshake initiation or a keepalive that waits for
/// [`QueuedTunnel::poll_transmit`]. A new message replaces the waiting one.
struct Control {
    buf: [u8; HandshakeInit::LEN],
    /// The length of the waiting message, or 0 if no message waits.
    len: usize,
}

impl Control {
    /// Keeps `message` until [`QueuedTunnel::poll_transmit`] gives it out.
    fn keep(&mut self, message: &[u8]) {
        self.buf[..message.len()].copy_from_slice(message);
        self.len = message.len();
    }
}

/// Encrypts the payload in `buf` in place, and returns the action of
/// [`TunnelState::send_to_net`].
///
/// After [`SendAction::Send`], the packet of `buf` is the data message. After
/// the other actions and after an error, the packet is the payload again.
fn seal<'s>(
    state: &'s mut TunnelState,
    now: Instant,
    buf: &mut PacketBuf,
) -> Result<SendAction<'s>, Error> {
    let payload_len = check_room(buf)?;
    buf.take_headroom(HEADROOM)
        .map_err(|_| Error::BufferTooSmall)?;
    buf.take_tailroom(TAILROOM)
        .map_err(|_| Error::BufferTooSmall)?;

    let action = state.send_to_net(now, buf, payload_len);
    match action {
        Ok(SendAction::Send { len }) => buf.keep(0, usize::from(len)),
        _ => buf.keep(HEADROOM, usize::from(payload_len)),
    }
    .map_err(|_| Error::BufferTooSmall)?;
    action
}

/// Returns the length of the payload in `buf` if the tunnel can encrypt it in
/// place.
fn check_room(buf: &PacketBuf) -> Result<u16, Error> {
    if buf.len() > MAX_PAYLOAD_LEN {
        return Err(Error::IncorrectPacketLength);
    }
    if buf.headroom() < HEADROOM || buf.tailroom() < TAILROOM {
        return Err(Error::BufferTooSmall);
    }
    u16::try_from(buf.len()).map_err(|_| Error::IncorrectPacketLength)
}

/// Returns the number of bytes of the buffer of `buf`: the headroom, the
/// packet, and the tailroom.
fn buffer_len(buf: &PacketBuf) -> usize {
    buf.headroom() + buf.len() + buf.tailroom()
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant, SystemTime};

    use scion_sdk_buffer_pool::{BufferPool, PacketBuf};
    use x25519_dalek::StaticSecret;

    use super::{HEADROOM, PendingBudget, QueuedTunnel, TAILROOM, Transmit};
    use crate::{
        DATA_OVERHEAD, Error, MAX_PAYLOAD_LEN, PAYLOAD_OFFSET, RecvAction, SendAction,
        StaticKeypair, TunnelConfig, TunnelState,
        timers::{KEEPALIVE_TIMEOUT, REKEY_ATTEMPT_TIME, REKEY_TIMEOUT},
    };

    const BUF_SIZE: usize = 2048;
    const MAX_PAYLOADS: usize = 8;

    /// A message that the queued tunnel gave to the test.
    #[derive(Debug)]
    enum Sent {
        Data(Vec<u8>),
        Control(Vec<u8>),
    }

    /// A queued initiator and a plain responder.
    struct Pair {
        pool: BufferPool,
        budget: PendingBudget,
        initiator: QueuedTunnel,
        responder: TunnelState,
    }

    /// Returns two tunnels that are peers of each other.
    fn peers(now: Instant) -> (TunnelState, TunnelState) {
        let first = StaticKeypair::new(StaticSecret::random());
        let second = StaticKeypair::new(StaticSecret::random());
        let tunnel = |static_keypair, peer_static_public, index| {
            TunnelState::new(
                TunnelConfig {
                    static_keypair,
                    peer_static_public,
                    preshared_key: None,
                    peer_sockaddr: None,
                    index,
                    persistent_keepalive: None,
                },
                now,
                SystemTime::now(),
            )
        };
        (
            tunnel(first.clone(), *second.public(), 1),
            tunnel(second, *first.public(), 2),
        )
    }

    /// Returns the messages that `tunnel` gives out.
    fn drain(tunnel: &mut QueuedTunnel) -> Vec<Sent> {
        std::iter::from_fn(|| {
            tunnel.poll_transmit().map(|message| {
                match message {
                    Transmit::Data(buf) => Sent::Data(buf.to_vec()),
                    Transmit::Control(bytes) => Sent::Control(bytes.to_vec()),
                }
            })
        })
        .collect()
    }

    /// Gives `message` to `tunnel`. Returns the result and the buffer, which
    /// holds the answer or the payload.
    fn deliver(tunnel: &mut QueuedTunnel, now: Instant, message: &[u8]) -> (RecvAction, Vec<u8>) {
        let mut buf = message.to_vec();
        let action = tunnel
            .recv_from_net(now, &mut buf)
            .expect("the tunnel takes the message");
        (action, buf)
    }

    /// Gives `message` to `tunnel`, and returns the answer of the tunnel.
    fn answer(tunnel: &mut QueuedTunnel, now: Instant, message: &[u8]) -> Vec<u8> {
        let (RecvAction::Send { len }, mut buf) = deliver(tunnel, now, message) else {
            panic!("expected an answer");
        };
        buf.truncate(usize::from(len));
        buf
    }

    /// Gives `message` to `tunnel`, and returns the payload that it carries.
    fn payload_of(tunnel: &mut QueuedTunnel, now: Instant, message: &[u8]) -> Vec<u8> {
        let (RecvAction::Data { offset, len }, buf) = deliver(tunnel, now, message) else {
            panic!("expected a payload");
        };
        buf[usize::from(offset)..usize::from(offset) + usize::from(len)].to_vec()
    }

    impl Pair {
        fn new(now: Instant) -> Self {
            Self::build(now, BUF_SIZE, PendingBudget::new(usize::MAX))
        }

        fn with_buf_size(now: Instant, buf_size: usize) -> Self {
            Self::build(now, buf_size, PendingBudget::new(usize::MAX))
        }

        fn with_budget(now: Instant, budget: PendingBudget) -> Self {
            Self::build(now, BUF_SIZE, budget)
        }

        fn build(now: Instant, buf_size: usize, budget: PendingBudget) -> Self {
            let (initiator, responder) = peers(now);
            Self {
                pool: BufferPool::new(buf_size, 8),
                initiator: QueuedTunnel::new(initiator, MAX_PAYLOADS, budget.clone()),
                budget,
                responder,
            }
        }

        fn payload(&self, data: &[u8]) -> PacketBuf {
            PacketBuf::copy_with_room(&self.pool, HEADROOM, data, TAILROOM)
                .expect("the payload fits")
        }

        /// Returns the messages that the initiator gives out.
        fn transmitted(&mut self) -> Vec<Sent> {
            drain(&mut self.initiator)
        }

        /// Sends the first payload, and returns the handshake initiation.
        fn initiate(&mut self, now: Instant, data: &[u8]) -> Vec<u8> {
            let payload = self.payload(data);
            self.initiator
                .send(now, payload)
                .expect("the initiator keeps the payload");
            self.control()
        }

        /// Returns the only message that the initiator gives out, which must
        /// be a handshake initiation or a keepalive.
        fn control(&mut self) -> Vec<u8> {
            let sent = self.transmitted();
            let [Sent::Control(message)] = sent.as_slice() else {
                panic!("expected one handshake initiation or keepalive, got {sent:?}");
            };
            message.clone()
        }

        /// Sends a payload that the initiator keeps.
        fn keep(&mut self, now: Instant, data: &[u8]) {
            let payload = self.payload(data);
            self.initiator
                .send(now, payload)
                .expect("the initiator keeps the payload");
            let sent = self.transmitted();
            assert!(sent.is_empty(), "{sent:?}");
        }

        /// Gives a message to the initiator. Returns the messages that the
        /// initiator then gives out, but not the answer to the message.
        fn recv(&mut self, now: Instant, message: &mut [u8]) -> Vec<Sent> {
            self.initiator
                .recv_from_net(now, message)
                .expect("the initiator takes the message");
            self.transmitted()
        }

        /// Gives the initiation to the responder and the response to the
        /// initiator. Returns the messages that the initiator then sends.
        fn respond(&mut self, now: Instant, init: &[u8]) -> Vec<Sent> {
            let mut response = self.response(now, init);
            self.recv(now, &mut response)
        }

        /// Returns the answer of the responder to `init`.
        fn response(&mut self, now: Instant, init: &[u8]) -> Vec<u8> {
            let mut buf = init.to_vec();
            let RecvAction::Send { len } = self
                .responder
                .recv_from_net(now, &mut buf)
                .expect("the responder answers the initiation")
            else {
                panic!("expected a handshake response");
            };
            buf.truncate(usize::from(len));
            buf
        }

        /// Returns a new initiation of the responder.
        fn responder_initiation(&mut self, now: Instant) -> Vec<u8> {
            self.responder
                .initiate_session(now)
                .expect("the responder initiates")
                .to_vec()
        }

        /// Opens each data message at the responder and returns the payloads.
        fn open(&mut self, now: Instant, sent: &[Sent]) -> Vec<Vec<u8>> {
            sent.iter()
                .map(|sent| {
                    let Sent::Data(message) = sent else {
                        panic!("expected a data message, got {sent:?}");
                    };
                    self.open_one(now, message)
                })
                .collect()
        }

        fn open_one(&mut self, now: Instant, message: &[u8]) -> Vec<u8> {
            let mut buf = message.to_vec();
            let RecvAction::Data { offset, len } = self
                .responder
                .recv_from_net(now, &mut buf)
                .expect("the message opens")
            else {
                panic!("expected a payload");
            };
            buf[usize::from(offset)..usize::from(offset) + usize::from(len)].to_vec()
        }

        /// Sends a payload while the initiator holds a session, and returns
        /// the data message.
        fn send_data(&mut self, now: Instant, data: &[u8]) -> Vec<u8> {
            let payload = self.payload(data);
            self.initiator
                .send(now, payload)
                .expect("the initiator encrypts the payload");
            let sent = self.transmitted();
            let [Sent::Data(message)] = sent.as_slice() else {
                panic!("expected one data message, got {sent:?}");
            };
            message.clone()
        }

        /// Returns a data message of the responder that carries `data`.
        fn responder_data(&mut self, now: Instant, data: &[u8]) -> Vec<u8> {
            let mut buf = vec![0u8; DATA_OVERHEAD + data.len()];
            buf[PAYLOAD_OFFSET..PAYLOAD_OFFSET + data.len()].copy_from_slice(data);
            let payload_len = u16::try_from(data.len()).expect("the payload length fits");
            let Ok(SendAction::Send { len }) =
                self.responder.send_to_net(now, &mut buf, payload_len)
            else {
                panic!("expected a data message of the responder");
            };
            buf.truncate(usize::from(len));
            buf
        }
    }

    #[test]
    fn kept_payloads_go_out_in_their_order_after_the_handshake() {
        let now = Instant::now();
        let mut pair = Pair::new(now);

        let init = pair.initiate(now, b"first");
        pair.keep(now, b"second");
        assert_eq!(pair.budget.used_bytes(), 2 * BUF_SIZE);

        let sent = pair.respond(now, &init);
        assert_eq!(
            pair.open(now, &sent),
            vec![b"first".to_vec(), b"second".to_vec()]
        );
        assert_eq!(pair.budget.used_bytes(), 0);

        let message = pair.send_data(now, b"third");
        assert_eq!(pair.open_one(now, &message), b"third");
    }

    #[test]
    fn a_new_payload_goes_out_behind_the_kept_payloads() {
        let now = Instant::now();
        let mut pair = Pair::new(now);

        let init = pair.initiate(now, b"first");
        pair.keep(now, b"second");

        // The response reaches the state directly, so the tunnel holds a
        // session and still keeps the payloads.
        let mut response = pair.response(now, &init);
        pair.initiator
            .state
            .recv_from_net(now, &mut response)
            .expect("the initiator takes the response");

        let payload = pair.payload(b"third");
        pair.initiator
            .send(now, payload)
            .expect("the initiator encrypts the payloads");
        let sent = pair.transmitted();
        assert_eq!(
            pair.open(now, &sent),
            vec![b"first".to_vec(), b"second".to_vec(), b"third".to_vec()]
        );
        assert_eq!(pair.budget.used_bytes(), 0);
    }

    /// An initiation from the peer does not end the handshake of the tunnel:
    /// the tunnel starts no new handshake, so the peer can still answer the
    /// initiation of the tunnel.
    #[test]
    fn an_initiation_from_the_peer_keeps_the_handshake_of_the_tunnel() {
        let now = Instant::now();
        let mut pair = Pair::new(now);

        let init = pair.initiate(now, b"first");
        let mut peer_init = pair.responder_initiation(now);
        let sent = pair.recv(now, &mut peer_init);
        assert!(sent.is_empty(), "{sent:?}");
        pair.keep(now, b"second");

        let sent = pair.respond(now, &init);
        assert_eq!(
            pair.open(now, &sent),
            vec![b"first".to_vec(), b"second".to_vec()]
        );
    }

    /// If the peer confirms neither handshake, `send` starts a new handshake
    /// when the wait after the answer of the tunnel ends.
    #[test]
    fn send_starts_a_handshake_after_the_wait_for_the_peer() {
        let now = Instant::now();
        let mut pair = Pair::new(now);

        pair.initiate(now, b"first");
        let mut peer_init = pair.responder_initiation(now);
        pair.recv(now, &mut peer_init);
        pair.keep(now + REKEY_TIMEOUT / 2, b"second");

        let later = now + REKEY_TIMEOUT;
        let init = pair.initiate(later, b"third");
        let sent = pair.respond(later, &init);
        assert_eq!(
            pair.open(later, &sent),
            vec![b"first".to_vec(), b"second".to_vec(), b"third".to_vec()]
        );
    }

    #[test]
    fn update_timers_starts_a_handshake_after_the_wait_for_the_peer() {
        let now = Instant::now();
        let mut pair = Pair::new(now);

        pair.initiate(now, b"first");
        let mut peer_init = pair.responder_initiation(now);
        pair.recv(now, &mut peer_init);

        let later = now + REKEY_TIMEOUT;
        pair.initiator
            .update_timers(later)
            .expect("the tunnel is not expired");
        let init = pair.control();
        let sent = pair.respond(later, &init);
        assert_eq!(pair.open(later, &sent), vec![b"first".to_vec()]);
    }

    /// A tunnel that answered an initiation keeps the payloads until the first
    /// message of the initiator confirms the session.
    #[test]
    fn a_responder_sends_its_kept_payloads_when_the_initiator_confirms_the_session() {
        let now = Instant::now();
        let mut pair = Pair::new(now);

        let peer_init = pair.responder_initiation(now);
        let mut response = answer(&mut pair.initiator, now, &peer_init);
        pair.keep(now, b"kept");

        let RecvAction::Send { len } = pair
            .responder
            .recv_from_net(now, &mut response)
            .expect("the peer takes the response")
        else {
            panic!("expected a keepalive");
        };
        response.truncate(usize::from(len));
        let sent = pair.recv(now, &mut response);
        assert_eq!(pair.open(now, &sent), vec![b"kept".to_vec()]);
        assert_eq!(pair.budget.used_bytes(), 0);
    }

    #[test]
    fn crossing_initiations_of_two_queued_tunnels_complete() {
        let now = Instant::now();
        let pool = BufferPool::new(BUF_SIZE, 8);
        let budget = PendingBudget::new(usize::MAX);
        let (first, second) = peers(now);
        let mut first = QueuedTunnel::new(first, MAX_PAYLOADS, budget.clone());
        let mut second = QueuedTunnel::new(second, MAX_PAYLOADS, budget.clone());
        let payload = |data: &[u8]| {
            PacketBuf::copy_with_room(&pool, HEADROOM, data, TAILROOM).expect("the payload fits")
        };
        let only_control = |sent: Vec<Sent>| {
            let [Sent::Control(message)] = sent.as_slice() else {
                panic!("expected one handshake initiation, got {sent:?}");
            };
            message.clone()
        };
        let only_data = |sent: Vec<Sent>| {
            let [Sent::Data(message)] = sent.as_slice() else {
                panic!("expected one data message, got {sent:?}");
            };
            message.clone()
        };

        first
            .send(now, payload(b"from first"))
            .expect("the tunnel keeps the payload");
        second
            .send(now, payload(b"from second"))
            .expect("the tunnel keeps the payload");
        let first_init = only_control(drain(&mut first));
        let second_init = only_control(drain(&mut second));

        let second_response = answer(&mut first, now, &second_init);
        assert!(drain(&mut first).is_empty());
        let first_response = answer(&mut second, now, &first_init);
        assert!(drain(&mut second).is_empty());

        answer(&mut second, now, &second_response);
        let second_data = only_data(drain(&mut second));
        answer(&mut first, now, &first_response);
        let first_data = only_data(drain(&mut first));

        assert_eq!(payload_of(&mut first, now, &second_data), b"from second");
        assert_eq!(payload_of(&mut second, now, &first_data), b"from first");
        assert_eq!(budget.used_bytes(), 0);
    }

    #[test]
    fn a_full_queue_drops_the_payload() {
        let now = Instant::now();
        let mut pair = Pair::new(now);

        pair.initiate(now, b"0");
        for _ in 1..MAX_PAYLOADS {
            pair.keep(now, b"n");
        }

        let payload = pair.payload(b"last");
        assert_eq!(pair.initiator.send(now, payload), Err(Error::QueueFull));
        let sent = pair.transmitted();
        assert!(sent.is_empty(), "{sent:?}");
        assert_eq!(pair.budget.used_bytes(), MAX_PAYLOADS * BUF_SIZE);
    }

    /// The two tunnels share one budget. A tunnel without room for the payload
    /// still starts a handshake, so that it gets a session.
    #[test]
    fn a_full_budget_drops_the_payload_but_starts_the_handshake() {
        let now = Instant::now();
        let budget = PendingBudget::new(2 * BUF_SIZE);
        let mut full = Pair::with_budget(now, budget.clone());
        let mut other = Pair::with_budget(now, budget.clone());

        let full_init = full.initiate(now, b"first");
        full.keep(now, b"second");

        let payload = other.payload(b"dropped");
        assert_eq!(other.initiator.send(now, payload), Err(Error::QueueFull));
        let init = other.control();
        let payload = other.payload(b"dropped again");
        assert_eq!(other.initiator.send(now, payload), Err(Error::QueueFull));
        let sent = other.transmitted();
        assert!(sent.is_empty(), "{sent:?}");
        let sent = other.respond(now, &init);
        assert!(sent.is_empty(), "{sent:?}");
        let later = other.send_data(now, b"later");
        assert_eq!(other.open_one(now, &later), b"later");

        full.respond(now, &full_init);
        assert_eq!(budget.used_bytes(), 0);
    }

    #[test]
    fn a_dropped_tunnel_gives_its_bytes_back() {
        let now = Instant::now();
        let budget = PendingBudget::new(usize::MAX);
        let mut pair = Pair::with_budget(now, budget.clone());

        pair.initiate(now, b"first");
        assert_eq!(budget.used_bytes(), BUF_SIZE);
        drop(pair);
        assert_eq!(budget.used_bytes(), 0);
    }

    #[test]
    fn a_payload_without_enough_room_is_an_error() {
        let now = Instant::now();
        let mut pair = Pair::new(now);

        let buf = PacketBuf::copy_with_room(&pair.pool, HEADROOM - 1, b"x", TAILROOM)
            .expect("the payload fits");
        assert_eq!(pair.initiator.send(now, buf), Err(Error::BufferTooSmall));

        let small = BufferPool::new(HEADROOM + 1 + TAILROOM - 1, 1);
        let buf = PacketBuf::copy_with_room(&small, HEADROOM, b"x", 0).expect("the payload fits");
        assert_eq!(pair.initiator.send(now, buf), Err(Error::BufferTooSmall));
    }

    #[test]
    fn a_payload_without_enough_room_leaves_the_kept_payloads() {
        let now = Instant::now();
        let mut pair = Pair::new(now);

        let init = pair.initiate(now, b"first");
        let buf = PacketBuf::copy_with_room(&pair.pool, HEADROOM - 1, b"x", TAILROOM)
            .expect("the payload fits");
        assert_eq!(pair.initiator.send(now, buf), Err(Error::BufferTooSmall));
        assert_eq!(pair.budget.used_bytes(), BUF_SIZE);

        let sent = pair.respond(now, &init);
        assert_eq!(pair.open(now, &sent), vec![b"first".to_vec()]);
    }

    #[test]
    fn a_payload_that_is_too_long_is_an_error() {
        let now = Instant::now();
        let mut pair = Pair::with_buf_size(now, HEADROOM + MAX_PAYLOAD_LEN + 1 + TAILROOM);

        let buf = pair.payload(&vec![0u8; MAX_PAYLOAD_LEN + 1]);
        assert_eq!(
            pair.initiator.send(now, buf),
            Err(Error::IncorrectPacketLength)
        );
    }

    #[test]
    fn the_longest_payload_gives_a_data_message_of_the_right_length() {
        let now = Instant::now();
        let mut pair = Pair::with_buf_size(now, HEADROOM + MAX_PAYLOAD_LEN + TAILROOM);

        let init = pair.initiate(now, b"first");
        pair.respond(now, &init);

        let payload = vec![7u8; MAX_PAYLOAD_LEN];
        let message = pair.send_data(now, &payload);
        assert_eq!(message.len(), usize::from(u16::MAX));
        assert_eq!(pair.open_one(now, &message), payload);
    }

    #[test]
    fn update_timers_repeats_the_initiation() {
        let now = Instant::now();
        let mut pair = Pair::new(now);
        let init = pair.initiate(now, b"first");

        let later = now + REKEY_TIMEOUT + Duration::from_secs(1);
        pair.initiator
            .update_timers(later)
            .expect("the tunnel is not expired");
        let repeated = pair.control();
        assert_eq!(repeated.len(), init.len());
        assert_ne!(repeated, init);

        let sent = pair.respond(later, &repeated);
        assert_eq!(pair.open(later, &sent), vec![b"first".to_vec()]);
    }

    #[test]
    fn a_new_control_message_replaces_a_waiting_one() {
        let now = Instant::now();
        let mut pair = Pair::new(now);
        let payload = pair.payload(b"first");
        pair.initiator
            .send(now, payload)
            .expect("the initiator keeps the payload");

        let later = now + REKEY_TIMEOUT + Duration::from_secs(1);
        pair.initiator
            .update_timers(later)
            .expect("the tunnel is not expired");
        let init = pair.control();
        let sent = pair.respond(later, &init);
        assert_eq!(pair.open(later, &sent), vec![b"first".to_vec()]);
    }

    #[test]
    fn an_expired_tunnel_drops_its_kept_payloads() {
        let now = Instant::now();
        let mut pair = Pair::new(now);
        pair.initiate(now, b"first");
        pair.keep(now, b"second");
        assert_eq!(pair.budget.used_bytes(), 2 * BUF_SIZE);

        let expired = now + REKEY_ATTEMPT_TIME + Duration::from_secs(1);
        assert_eq!(
            pair.initiator.update_timers(expired),
            Err(Error::ConnectionExpired)
        );
        assert_eq!(pair.budget.used_bytes(), 0);
        let payload = pair.payload(b"third");
        assert_eq!(
            pair.initiator.send(expired, payload),
            Err(Error::ConnectionExpired)
        );

        // A new initiation of the peer makes the tunnel usable again, and no
        // dropped payload goes out.
        let peer_init = pair.responder_initiation(expired);
        let mut response = answer(&mut pair.initiator, expired, &peer_init);
        let RecvAction::Send { len } = pair
            .responder
            .recv_from_net(expired, &mut response)
            .expect("the peer takes the response")
        else {
            panic!("expected a keepalive");
        };
        response.truncate(usize::from(len));
        let sent = pair.recv(expired, &mut response);
        assert!(sent.is_empty(), "{sent:?}");
    }

    #[test]
    fn update_timers_answers_data_with_a_keepalive() {
        let now = Instant::now();
        let mut pair = Pair::new(now);
        let init = pair.initiate(now, b"first");
        let sent = pair.respond(now, &init);
        pair.open(now, &sent);

        let later = now + Duration::from_secs(1);
        let mut data = pair.responder_data(later, b"reply");
        let sent = pair.recv(later, &mut data);
        assert!(sent.is_empty(), "{sent:?}");

        let silent = later + KEEPALIVE_TIMEOUT;
        pair.initiator
            .update_timers(silent)
            .expect("the tunnel is not expired");
        let mut keepalive = pair.control();
        assert_eq!(keepalive.len(), DATA_OVERHEAD);
        pair.responder
            .recv_from_net(silent, &mut keepalive)
            .expect("the responder takes the keepalive");
    }

    #[test]
    fn poll_transmit_gives_a_control_message_before_the_data_messages() {
        let now = Instant::now();
        let mut pair = Pair::new(now);
        let init = pair.initiate(now, b"first");
        let sent = pair.respond(now, &init);
        pair.open(now, &sent);
        let later = now + Duration::from_secs(1);
        let mut data = pair.responder_data(later, b"reply");
        pair.recv(later, &mut data);

        let silent = later + KEEPALIVE_TIMEOUT;
        pair.initiator
            .update_timers(silent)
            .expect("the tunnel is not expired");
        let payload = pair.payload(b"second");
        pair.initiator
            .send(silent, payload)
            .expect("the initiator encrypts the payload");
        let sent = pair.transmitted();
        let [Sent::Control(keepalive), Sent::Data(message)] = sent.as_slice() else {
            panic!("expected a keepalive and a data message, got {sent:?}");
        };
        assert_eq!(keepalive.len(), DATA_OVERHEAD);
        assert_eq!(pair.open_one(silent, message), b"second");
    }
}
