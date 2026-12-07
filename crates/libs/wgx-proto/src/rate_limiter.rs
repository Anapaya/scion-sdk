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
// Later versions of gotatun use the MPL-2.0 license. Do not copy code from
// them into this file.

//! The cookie mechanism of a responder.
//!
//! A responder that receives many handshakes is under load. A handshake costs
//! the responder several Diffie-Hellman operations. The responder therefore
//! answers a handshake with a cookie reply instead of processing it. The
//! cookie depends on the IP address and the UDP port of the sender. The sender
//! repeats the handshake and keys `mac2` with the cookie, which proves that it
//! can receive at the address that it sends from. See sections 5.3 and 5.4.7
//! of the [whitepaper](https://www.wireguard.com/papers/wireguard.pdf).
//!
//! [`RateLimiter`] is the part of a responder that does this. It examines a
//! message before a tunnel does, so that it rejects a message before the
//! tunnel spends work on it. A [`TunnelState`](crate::TunnelState) consumes a
//! cookie reply and keys its next handshake with the cookie by itself.
//!
//! # Limits
//!
//! The whitepaper says that a responder under load sends cookie replies, but it
//! does not say when a responder is under load. The rate limiter applies three
//! limits in each period of one second. Only a handshake that goes to the
//! tunnel counts, because only such a handshake costs Diffie-Hellman
//! operations.
//!
//! 1. The global limit: after `limit` handshakes from all sources, each handshake must carry a
//!    cookie. This limit stops a flood from many spoofed addresses.
//! 2. The source limit: after [`SOURCE_LIMIT`] handshakes from one source without a check of the
//!    cookie, each handshake from this source must carry a cookie. A peer that gets a cookie reply
//!    waits [`REKEY_TIMEOUT`] before its next handshake. With this limit, a flood from one spoofed
//!    source does not delay all peers.
//! 3. The cookie limit: while the global limit applies, the rate limiter drops a handshake with a
//!    valid cookie from a source that sent [`COOKIE_LIMIT`] handshakes with a valid cookie in this
//!    period. This limit stops a flood from a sender that can receive at its address.
//!
//! The rate limiter drops a handshake only while the global limit applies.
//! Below the global limit, no limit applies to handshakes with a valid
//! cookie. Many peers behind one NAT address are one source. After the source
//! limit, they need a cookie, but they can still connect.
//!
//! For the same reason, one source that can receive at its address can reach
//! the global limit by itself. All other peers then need a cookie, and the
//! cookie limit drops the handshakes of this source. wireguard-go and the
//! Linux kernel have the same property.
//!
//! ## Sources
//!
//! A source is an IPv4 address or an IPv6 /64 prefix. One host can usually
//! send from and receive at every address of its /64 prefix. With a count for
//! each IPv6 address, such a host can change its address for each handshake,
//! and it then never reaches the source limit or the cookie limit.
//!
//! The rate limiter counts up to `limit + COOKIE_SOURCES` sources in each
//! period. Handshakes that go without a check of the cookie add at most
//! `limit` sources, because the global limit stops them. Room for
//! [`COOKIE_SOURCES`] sources with a valid cookie therefore stays free. The
//! rate limiter drops a handshake with a valid cookie from a source that it
//! cannot count. It reaches this number of sources only after more than
//! `limit` handshakes, so this drop also happens only while the global limit
//! applies. To fill the room, a sender must receive at [`COOKIE_SOURCES`]
//! sources and send a handshake from each of them in each period.
//!
//! # Difference to the whitepaper
//!
//! The rate limiter implements the whitepaper. It differs from the whitepaper
//! only in these points, where it follows gotatun 0.10.3, wireguard-go, or the
//! Linux kernel:
//!
//! - The whitepaper has one load state for the full responder. The global limit implements it. The
//!   source limit comes from gotatun. The cookie limit comes from wireguard-go and the Linux
//!   kernel. The /64 prefix as a source and the drop of a source that the rate limiter cannot count
//!   come from the Linux kernel.
//! - The whitepaper, wireguard-go, and the Linux kernel make a new random secret every 120 seconds.
//!   The rate limiter, as gotatun, makes one random secret at the start and puts the number of the
//!   current 128-second interval into each cookie. The cookies change each interval in both
//!   designs, and `verify` makes no system call for random numbers. A leaked secret gives the
//!   cookies of all intervals, but the memory read that leaks it also gives the private key.
//! - The whitepaper, wireguard-go, and the Linux kernel use 24 random bytes as the nonce of a
//!   cookie reply. The rate limiter, as gotatun, derives the nonce from a random key and a counter.
//!   This nonce is also unpredictable and does not repeat, and `verify` makes no system call for
//!   random numbers.
//!
//! ## Difference to gotatun 0.10.3, wireguard-go, and the Linux kernel
//!
//! - gotatun has only the source limit.
//! - wireguard-go and the Linux kernel have only the global limit and the cookie limit. They
//!   measure the load with the length of their queue of handshakes. They apply the cookie limit
//!   with a token bucket of 20 handshakes per second and a burst of 5.
//! - gotatun and wireguard-go count each IPv6 address as one source.
//!
//! [`REKEY_TIMEOUT`]: crate::timers::REKEY_TIMEOUT

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    time::{Duration, Instant},
};

use constant_time_eq::constant_time_eq;
use ring::rand::{SystemRandom, generate};
use x25519_dalek::PublicKey;
use zerocopy::IntoBytes;

use crate::{
    crypto::{KEY_LEN, LABEL_COOKIE, LABEL_MAC1, b2s_hash, b2s_keyed_mac_16, xaead_seal_cookie},
    error::Error,
    handshake::{MAC1_FROM_END, MAC2_FROM_END},
    wire::{COOKIE_LEN, CookieReply, MAC_LEN, Message, parse},
};

/// The length of a cookie interval.
///
/// The value comes from gotatun. gotatun uses 128 seconds and not the 120
/// seconds of the whitepaper, because a division by 128 is a shift.
const COOKIE_INTERVAL: Duration = Duration::from_secs(128);

/// The length of a period of the counts.
const PERIOD: Duration = Duration::from_secs(1);

/// The source limit: the number of handshakes in one period that the rate
/// limiter accepts from one source without a check of the cookie.
pub const SOURCE_LIMIT: u32 = 20;

/// The cookie limit: while the global limit applies, the rate limiter drops a
/// handshake with a valid cookie from a source that sent this number of
/// handshakes with a valid cookie in the period.
///
/// wireguard-go and the Linux kernel use the same number.
pub const COOKIE_LIMIT: u32 = 20;

/// The room for sources with a valid cookie in one period.
///
/// The Linux kernel holds the same number of sources on a host with more than
/// 1 GiB of memory.
pub const COOKIE_SOURCES: usize = 1 << 16;

/// The largest global limit that [`RateLimiter::new`] takes.
///
/// The rate limiter counts up to `limit + COOKIE_SOURCES` sources, so this
/// bound keeps that memory below about 4 MB.
pub const MAX_LIMIT: u64 = 1 << 14;

/// The decision of [`RateLimiter::verify`].
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Verdict {
    /// The message can go to the tunnel.
    Accept,
    /// A limit requires a cookie, and the message holds no valid `mac2`. The
    /// first `len` bytes of the buffer hold a cookie reply for the sender.
    CookieReply {
        /// The length of the cookie reply, in bytes.
        len: u16,
    },
    /// The message holds a valid cookie, but its source reached the cookie
    /// limit, or the rate limiter cannot count its source. The caller drops
    /// the message.
    Drop,
}

/// The error of [`RateLimiter::new`].
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum BuildError {
    /// The global limit is not larger than [`SOURCE_LIMIT`], or it is larger
    /// than [`MAX_LIMIT`].
    #[error("the global limit {0} is not in {min}..={max}", min = SOURCE_LIMIT + 1, max = MAX_LIMIT)]
    InvalidLimit(u64),
    /// The operating system provides no random numbers.
    #[error("the operating system provides no random numbers")]
    NoRandomNumbers,
}

/// The cookie mechanism of a responder that holds one static key.
///
/// The rate limiter applies the limits of the [module](self) in periods of
/// one second. A period starts with the first handshake with a valid `mac1`
/// that arrives one second or more after the start of the last period. The limits apply to
/// each rate limiter on its own.
pub struct RateLimiter {
    /// The key of `mac1`: `HASH(LABEL_MAC1 || static_public)`.
    mac1_key: [u8; KEY_LEN],
    /// The key that seals a cookie: `HASH(LABEL_COOKIE || static_public)`.
    cookie_key: [u8; KEY_LEN],
    /// The random key of the MAC that makes a cookie.
    secret: [u8; KEY_LEN],
    /// The random key that derives the nonce of a cookie reply.
    nonce_key: [u8; KEY_LEN],
    /// The number of cookie replies sent. Each one gets a different nonce.
    nonce_counter: u64,
    /// The start of the first cookie interval. A new cookie interval starts
    /// every [`COOKIE_INTERVAL`] after it.
    cookie_start: Instant,
    /// The global limit.
    limit: u64,
    /// The handshakes of this period that went to the tunnel.
    counts: Counts,
}

impl RateLimiter {
    /// Builds a rate limiter for a responder with the static public key
    /// `static_public`.
    ///
    /// `limit` is the global limit. It must be larger than [`SOURCE_LIMIT`], so
    /// that a flood from one spoofed source does not reach it. It must not be
    /// larger than [`MAX_LIMIT`].
    ///
    /// # Errors
    ///
    /// Returns [`BuildError::InvalidLimit`] if `limit` is outside of these
    /// bounds, and [`BuildError::NoRandomNumbers`] if the operating system
    /// provides no random numbers.
    pub fn new(static_public: &PublicKey, limit: u64, now: Instant) -> Result<Self, BuildError> {
        if limit <= u64::from(SOURCE_LIMIT) || limit > MAX_LIMIT {
            return Err(BuildError::InvalidLimit(limit));
        }
        let rng = SystemRandom::new();
        let random_key = || {
            generate::<[u8; KEY_LEN]>(&rng)
                .map(|key| key.expose())
                .map_err(|_| BuildError::NoRandomNumbers)
        };

        Ok(Self {
            mac1_key: b2s_hash(LABEL_MAC1, static_public.as_bytes()),
            cookie_key: b2s_hash(LABEL_COOKIE, static_public.as_bytes()),
            secret: random_key()?,
            nonce_key: random_key()?,
            nonce_counter: 0,
            cookie_start: now,
            limit,
            counts: Counts::new(now, limit as usize + COOKIE_SOURCES),
        })
    }

    /// Examines the message in `buffer`, which arrived from `src`.
    ///
    /// `buffer` holds exactly one message. The method checks only handshake
    /// initiations and handshake responses, and it accepts every other
    /// message. It returns [`Error::InvalidMac`] for a handshake whose `mac1`
    /// is not valid. When a limit requires a cookie, it writes a cookie reply
    /// over a handshake whose `mac2` does not hold the cookie of `src`. It
    /// returns [`Verdict::Drop`] for a handshake with a valid cookie over the
    /// cookie limit or from a source that it cannot count.
    pub fn verify(
        &mut self,
        now: Instant,
        src: SocketAddr,
        buffer: &mut [u8],
    ) -> Result<Verdict, Error> {
        let sender_idx = match parse(buffer) {
            Ok(Message::HandshakeInit(init)) => init.sender_idx.get(),
            Ok(Message::HandshakeResp(resp)) => resp.head.sender_idx.get(),
            _ => return Ok(Verdict::Accept),
        };

        let mac1_off = buffer.len() - MAC1_FROM_END;
        let mac2_off = buffer.len() - MAC2_FROM_END;
        let computed_mac1 = b2s_keyed_mac_16(&self.mac1_key, &buffer[..mac1_off]);
        if !constant_time_eq(&computed_mac1, &buffer[mac1_off..mac2_off]) {
            return Err(Error::InvalidMac);
        }

        self.counts.reset_if_due(now);
        let source = source_of(src.ip());
        if self.requires_cookie(source) {
            let cookie = self.cookie(now, src);
            let computed_mac2 = b2s_keyed_mac_16(&cookie, &buffer[..mac2_off]);
            if !constant_time_eq(&computed_mac2, &buffer[mac2_off..]) {
                return Ok(self.write_cookie_reply(buffer, sender_idx, cookie));
            }
            if self.drops(source) {
                return Ok(Verdict::Drop);
            }
            self.counts.count(source).with_cookie += 1;
            return Ok(Verdict::Accept);
        }

        self.counts.count(source).without_cookie += 1;
        Ok(Verdict::Accept)
    }

    /// Returns true if the global limit or the source limit requires a cookie
    /// from `source`, or if the rate limiter cannot count `source`.
    fn requires_cookie(&self, source: IpAddr) -> bool {
        self.counts.total >= self.limit
            || self
                .counts
                .get(source)
                .is_none_or(|count| count.without_cookie >= SOURCE_LIMIT)
    }

    /// Returns true if the rate limiter drops a handshake with a valid cookie
    /// from `source`: the cookie limit applies, or the rate limiter cannot
    /// count `source`.
    fn drops(&self, source: IpAddr) -> bool {
        self.counts.get(source).is_none_or(|count| {
            self.counts.total >= self.limit && count.with_cookie >= COOKIE_LIMIT
        })
    }

    /// Writes a cookie reply over the handshake in `buffer`.
    ///
    /// The reply names `sender_idx`, the session index of the sender of the
    /// handshake. It seals `cookie` with `mac1` of the handshake.
    fn write_cookie_reply(
        &mut self,
        buffer: &mut [u8],
        sender_idx: u32,
        cookie: [u8; COOKIE_LEN],
    ) -> Verdict {
        let mac1_off = buffer.len() - MAC1_FROM_END;
        let mut reply = CookieReply::new();
        reply.receiver_idx.set(sender_idx);
        reply.nonce = self.next_nonce();
        reply.encrypted_cookie = xaead_seal_cookie(
            &self.cookie_key,
            &reply.nonce,
            cookie,
            &buffer[mac1_off..mac1_off + MAC_LEN],
        );
        buffer[..CookieReply::LEN].copy_from_slice(reply.as_bytes());

        Verdict::CookieReply {
            len: CookieReply::LEN as u16,
        }
    }

    /// Returns the cookie of `src`: `MAC(secret, interval || ip || port)`.
    ///
    /// `interval` counts the cookie intervals since `cookie_start`, so the
    /// cookie changes when a new cookie interval starts. An IPv4 address goes
    /// into the MAC as its IPv4-mapped IPv6 address.
    fn cookie(&self, now: Instant, src: SocketAddr) -> [u8; COOKIE_LEN] {
        let interval =
            now.saturating_duration_since(self.cookie_start).as_secs() / COOKIE_INTERVAL.as_secs();
        let ip = match src.ip() {
            IpAddr::V4(ip) => ip.to_ipv6_mapped(),
            IpAddr::V6(ip) => ip,
        };

        let mut input = [0u8; 8 + 16 + 2];
        input[..8].copy_from_slice(&interval.to_le_bytes());
        input[8..24].copy_from_slice(&ip.octets());
        input[24..].copy_from_slice(&src.port().to_be_bytes());
        b2s_keyed_mac_16(&self.secret, &input)
    }

    /// Returns a nonce that no earlier cookie reply used.
    fn next_nonce(&mut self) -> [u8; 24] {
        let counter = self.nonce_counter;
        self.nonce_counter = self.nonce_counter.wrapping_add(1);
        let hash = b2s_hash(&self.nonce_key, &counter.to_le_bytes());
        hash[..24].try_into().expect("the slice holds 24 bytes")
    }
}

/// The handshakes of one period that went to the tunnel.
struct Counts {
    /// The start of the period.
    period_start: Instant,
    /// The handshakes from all sources.
    total: u64,
    /// The handshakes of each source. The map has its full capacity from the
    /// start, and it never grows.
    sources: HashMap<IpAddr, SourceCount>,
    /// The largest number of sources in `sources`.
    max_sources: usize,
}

/// The handshakes of one source in one period that went to the tunnel.
#[derive(Clone, Copy, Default)]
struct SourceCount {
    /// The handshakes that went without a check of the cookie.
    without_cookie: u32,
    /// The handshakes that went with a valid cookie.
    with_cookie: u32,
}

impl Counts {
    fn new(now: Instant, max_sources: usize) -> Self {
        Self {
            period_start: now,
            total: 0,
            sources: HashMap::with_capacity(max_sources),
            max_sources,
        }
    }

    /// Sets all counts to zero and starts a new period, if the period is
    /// [`PERIOD`] or more old.
    fn reset_if_due(&mut self, now: Instant) {
        if now.saturating_duration_since(self.period_start) >= PERIOD {
            self.period_start = now;
            self.total = 0;
            self.sources.clear();
        }
    }

    /// Returns the counts of `source`, or `None` if the map is full and does
    /// not hold `source`.
    fn get(&self, source: IpAddr) -> Option<SourceCount> {
        match self.sources.get(&source) {
            Some(count) => Some(*count),
            None if self.is_full() => None,
            None => Some(SourceCount::default()),
        }
    }

    /// Counts a handshake of `source` that goes to the tunnel, and returns the
    /// counts of `source`.
    ///
    /// The caller makes sure that [`Counts::get`] returns counts for `source`.
    fn count(&mut self, source: IpAddr) -> &mut SourceCount {
        debug_assert!(self.get(source).is_some(), "the map cannot hold {source}");
        self.total = self.total.saturating_add(1);
        self.sources.entry(source).or_default()
    }

    /// Returns true if the map holds `max_sources` sources.
    fn is_full(&self) -> bool {
        self.sources.len() >= self.max_sources
    }
}

/// Returns the source of `ip`: the IPv4 address, or the /64 prefix of the
/// IPv6 address.
///
/// An IPv4-mapped IPv6 address is an IPv4 source.
fn source_of(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(addr) => IpAddr::V6(Ipv6Addr::from_bits(addr.to_bits() & (u128::MAX << 64))),
        ipv4 => ipv4,
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::{Ipv4Addr, SocketAddrV4, SocketAddrV6},
        time::SystemTime,
    };

    use x25519_dalek::StaticSecret;

    use super::*;
    use crate::{
        RecvAction, SendAction, StaticKeypair, TunnelConfig, TunnelState,
        wire::{HandshakeInit, HandshakeResp, MessageType},
    };

    const SRC: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 51820));

    /// The smallest global limit that a rate limiter takes.
    const LOW_LIMIT: u64 = SOURCE_LIMIT as u64 + 1;

    /// A global limit that the tests of the source limits do not reach.
    const HIGH_LIMIT: u64 = 1000;

    fn rate_limiter(static_public: &PublicKey, limit: u64, now: Instant) -> RateLimiter {
        RateLimiter::new(static_public, limit, now).expect("the limit is valid")
    }

    /// Returns an initiator and the static key of its responder.
    fn initiator(now: Instant) -> (TunnelState, StaticSecret) {
        let initiator_key = StaticSecret::random();
        let responder_key = StaticSecret::random();
        let tunnel = TunnelState::new(
            TunnelConfig {
                static_keypair: StaticKeypair::new(initiator_key),
                peer_static_public: PublicKey::from(&responder_key),
                preshared_key: None,
                peer_sockaddr: None,
                index: 1,
                persistent_keepalive: None,
            },
            now,
            SystemTime::now(),
        );
        (tunnel, responder_key)
    }

    fn initiation(tunnel: &mut TunnelState, now: Instant) -> Vec<u8> {
        let mut buffer = [0u8; 64];
        let SendAction::Handshake { initiation } = tunnel.send_to_net(now, &mut buffer, 0).unwrap()
        else {
            panic!("expected a handshake initiation");
        };
        initiation.to_vec()
    }

    /// Returns an initiator that started a handshake, and a rate limiter with
    /// the global limit `limit` for the responder of the initiator.
    fn setup(now: Instant, limit: u64) -> (TunnelState, RateLimiter) {
        let (mut tunnel, responder_key) = initiator(now);
        let limiter = rate_limiter(&PublicKey::from(&responder_key), limit, now);
        initiation(&mut tunnel, now);
        (tunnel, limiter)
    }

    /// Returns a handshake response, the responder that sent it, and the
    /// static public key of the initiator, which keys `mac1` of the response.
    ///
    /// The response carries a socket address if `initiator_sockaddr` holds one.
    fn response(
        now: Instant,
        initiator_sockaddr: Option<SocketAddr>,
    ) -> (Vec<u8>, TunnelState, PublicKey) {
        let initiator_keypair = StaticKeypair::new(StaticSecret::random());
        let responder_keypair = StaticKeypair::new(StaticSecret::random());
        let initiator_public = *initiator_keypair.public();
        let responder_public = *responder_keypair.public();
        let mut initiator = TunnelState::new(
            TunnelConfig {
                static_keypair: initiator_keypair,
                peer_static_public: responder_public,
                preshared_key: None,
                peer_sockaddr: None,
                index: 1,
                persistent_keepalive: None,
            },
            now,
            SystemTime::now(),
        );
        let mut responder = TunnelState::new(
            TunnelConfig {
                static_keypair: responder_keypair,
                peer_static_public: initiator_public,
                preshared_key: None,
                peer_sockaddr: initiator_sockaddr,
                index: 2,
                persistent_keepalive: None,
            },
            now,
            SystemTime::now(),
        );

        let mut message = initiation(&mut initiator, now);
        let Ok(RecvAction::Send { len }) = responder.recv_from_net(now, &mut message) else {
            panic!("expected a handshake response");
        };
        message.truncate(usize::from(len));
        (message, responder, initiator_public)
    }

    /// Sends a new handshake of `tunnel` from `src` through `limiter`, and
    /// returns the verdict. The tunnel does not consume a cookie reply.
    fn send(
        limiter: &mut RateLimiter,
        tunnel: &mut TunnelState,
        now: Instant,
        src: SocketAddr,
    ) -> Verdict {
        let mut message = tunnel.initiate_session(now).unwrap().to_vec();
        limiter.verify(now, src, &mut message).unwrap()
    }

    /// Sends new handshakes of `tunnel` from `src` through `limiter` up to the
    /// source limit. All of them pass.
    fn reach_source_limit(
        limiter: &mut RateLimiter,
        tunnel: &mut TunnelState,
        now: Instant,
        src: SocketAddr,
    ) {
        for _ in 0..SOURCE_LIMIT {
            assert_eq!(send(limiter, tunnel, now, src), Verdict::Accept);
        }
    }

    /// Sends a new handshake of `tunnel` from `src` through `limiter`, which
    /// answers with a cookie reply, and gives the reply to the tunnel.
    fn take_cookie(
        limiter: &mut RateLimiter,
        tunnel: &mut TunnelState,
        now: Instant,
        src: SocketAddr,
    ) {
        let mut message = tunnel.initiate_session(now).unwrap().to_vec();
        let Ok(Verdict::CookieReply { len }) = limiter.verify(now, src, &mut message) else {
            panic!("expected a cookie reply");
        };
        let reply = &mut message[..usize::from(len)];
        assert_eq!(tunnel.recv_from_net(now, reply), Ok(RecvAction::Nothing));
    }

    fn ipv4(last: u8) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, last), 51820))
    }

    /// Returns the IPv4 source with the number `n`.
    fn ipv4_source(n: u32) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::from_bits(n)), 51820)
    }

    /// Returns `message` with the cookie of `src` in `mac2`.
    fn with_cookie(
        limiter: &RateLimiter,
        now: Instant,
        message: &[u8],
        src: SocketAddr,
    ) -> Vec<u8> {
        let mut message = message.to_vec();
        let mac2_off = message.len() - MAC2_FROM_END;
        let mac2 = b2s_keyed_mac_16(&limiter.cookie(now, src), &message[..mac2_off]);
        message[mac2_off..].copy_from_slice(&mac2);
        message
    }

    /// Sends `message` without a cookie through `limiter` from the sources
    /// `0..limit`. The handshakes bring the count to the global limit.
    fn flood_without_cookie(limiter: &mut RateLimiter, now: Instant, message: &[u8], limit: u32) {
        for n in 0..limit {
            assert_eq!(
                limiter.verify(now, ipv4_source(n), &mut message.to_vec()),
                Ok(Verdict::Accept)
            );
        }
        assert!(matches!(
            limiter.verify(now, ipv4_source(limit), &mut message.to_vec()),
            Ok(Verdict::CookieReply { .. })
        ));
    }

    #[test]
    fn new_takes_a_limit_above_the_source_limit_up_to_the_largest_limit() {
        let now = Instant::now();
        let public = PublicKey::from(&StaticSecret::random());

        for limit in [0, u64::from(SOURCE_LIMIT), MAX_LIMIT + 1] {
            assert_eq!(
                RateLimiter::new(&public, limit, now).err(),
                Some(BuildError::InvalidLimit(limit))
            );
        }
        for limit in [LOW_LIMIT, MAX_LIMIT] {
            assert!(RateLimiter::new(&public, limit, now).is_ok());
        }
    }

    #[test]
    fn a_wrong_mac1_is_rejected() {
        let now = Instant::now();
        let (mut tunnel, mut limiter) = setup(now, LOW_LIMIT);

        let mut message = tunnel.initiate_session(now).unwrap().to_vec();
        message[HandshakeInit::LEN - MAC1_FROM_END] ^= 1;
        assert_eq!(
            limiter.verify(now, SRC, &mut message),
            Err(Error::InvalidMac)
        );
    }

    #[test]
    fn a_handshake_for_another_key_is_rejected() {
        let now = Instant::now();
        let (mut tunnel, _) = initiator(now);
        let other = PublicKey::from(&StaticSecret::random());
        let mut limiter = rate_limiter(&other, LOW_LIMIT, now);

        let mut message = initiation(&mut tunnel, now);
        assert_eq!(
            limiter.verify(now, SRC, &mut message),
            Err(Error::InvalidMac)
        );
    }

    #[test]
    fn other_messages_are_accepted_without_a_check() {
        let now = Instant::now();
        let (_, mut limiter) = setup(now, LOW_LIMIT);

        let mut data = [0u8; 48];
        data[0] = MessageType::Data.0;
        assert_eq!(limiter.verify(now, SRC, &mut data), Ok(Verdict::Accept));
        assert_eq!(limiter.verify(now, SRC, &mut []), Ok(Verdict::Accept));
    }

    #[test]
    fn a_handshake_type_with_a_wrong_length_is_accepted_without_a_check() {
        let now = Instant::now();
        let (_, mut limiter) = setup(now, LOW_LIMIT);

        for message_type in [MessageType::HandshakeInit, MessageType::HandshakeResp] {
            for len in 1..=HandshakeInit::LEN + 1 {
                let is_handshake = matches!(
                    (message_type, len),
                    (MessageType::HandshakeInit, HandshakeInit::LEN)
                        | (
                            MessageType::HandshakeResp,
                            HandshakeResp::LEN_PLAIN | HandshakeResp::LEN_WITH_ADDR
                        )
                );
                if is_handshake {
                    continue;
                }
                let mut message = vec![0u8; len];
                message[0] = message_type.0;
                assert_eq!(
                    limiter.verify(now, SRC, &mut message),
                    Ok(Verdict::Accept),
                    "type {} with {len} bytes",
                    message_type.0
                );
            }
        }
    }

    #[test]
    fn a_handshake_gets_a_cookie_and_then_passes_with_mac2() {
        let now = Instant::now();
        let (mut tunnel, mut limiter) = setup(now, LOW_LIMIT);
        reach_source_limit(&mut limiter, &mut tunnel, now, SRC);

        // The next handshake carries no cookie yet.
        let mut message = tunnel.initiate_session(now).unwrap().to_vec();
        let Ok(Verdict::CookieReply { len }) = limiter.verify(now, SRC, &mut message) else {
            panic!("expected a cookie reply");
        };
        let reply = &mut message[..usize::from(len)];
        assert!(matches!(parse(reply), Ok(Message::CookieReply(_))));
        assert_eq!(tunnel.recv_from_net(now, reply), Ok(RecvAction::Nothing));

        // The next handshake carries the cookie in `mac2`. It also brings the
        // count to the global limit.
        assert_eq!(send(&mut limiter, &mut tunnel, now, SRC), Verdict::Accept);

        // The cookie belongs to the IP address and the port of the sender.
        let other_port = SocketAddr::new(SRC.ip(), SRC.port() + 1);
        let other_ip = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, SRC.port(), 0, 0));
        for other in [other_port, other_ip] {
            assert!(
                matches!(
                    send(&mut limiter, &mut tunnel, now, other),
                    Verdict::CookieReply { .. }
                ),
                "{other} does not hold the cookie of {SRC}"
            );
        }
    }

    #[test]
    fn a_handshake_response_is_checked_as_an_initiation() {
        let now = Instant::now();
        for (initiator_sockaddr, len) in [
            (None, HandshakeResp::LEN_PLAIN),
            (Some(SRC), HandshakeResp::LEN_WITH_ADDR),
        ] {
            let (message, mut responder, initiator_public) = response(now, initiator_sockaddr);
            assert_eq!(message.len(), len);
            let mut limiter = rate_limiter(&initiator_public, LOW_LIMIT, now);

            let mut wrong = message.clone();
            wrong[len - MAC1_FROM_END] ^= 1;
            assert_eq!(limiter.verify(now, SRC, &mut wrong), Err(Error::InvalidMac));
            for _ in 0..SOURCE_LIMIT {
                assert_eq!(
                    limiter.verify(now, SRC, &mut message.clone()),
                    Ok(Verdict::Accept)
                );
            }

            // Over the source limit, the responder gets a cookie reply for its
            // response.
            let mut reply = message.clone();
            let Ok(Verdict::CookieReply { len }) = limiter.verify(now, SRC, &mut reply) else {
                panic!("expected a cookie reply");
            };
            assert_eq!(
                responder.recv_from_net(now, &mut reply[..usize::from(len)]),
                Ok(RecvAction::Nothing)
            );
        }
    }

    #[test]
    fn a_flood_from_many_sources_reaches_the_global_limit() {
        let now = Instant::now();
        let (mut tunnel, mut limiter) = setup(now, LOW_LIMIT);
        let sources = u8::try_from(LOW_LIMIT).unwrap();

        for last in 1..=sources {
            assert_eq!(
                send(&mut limiter, &mut tunnel, now, ipv4(last)),
                Verdict::Accept
            );
        }
        assert!(matches!(
            send(&mut limiter, &mut tunnel, now, ipv4(sources + 1)),
            Verdict::CookieReply { .. }
        ));
    }

    #[test]
    fn a_flood_from_one_source_requires_a_cookie_only_from_this_source() {
        let now = Instant::now();
        let (mut tunnel, mut limiter) = setup(now, HIGH_LIMIT);

        reach_source_limit(&mut limiter, &mut tunnel, now, SRC);
        for _ in 0..10 {
            assert!(matches!(
                send(&mut limiter, &mut tunnel, now, SRC),
                Verdict::CookieReply { .. }
            ));
        }
        // The cookie replies do not count, so the count stays below the
        // global limit.
        assert_eq!(limiter.counts.total, u64::from(SOURCE_LIMIT));
        assert_eq!(
            send(&mut limiter, &mut tunnel, now, ipv4(2)),
            Verdict::Accept
        );
    }

    #[test]
    fn at_the_global_limit_a_source_with_a_cookie_reaches_the_cookie_limit() {
        let now = Instant::now();
        // The handshakes with a cookie bring the count to the global limit.
        let limit = u64::from(SOURCE_LIMIT + COOKIE_LIMIT / 2);
        let (mut tunnel, mut limiter) = setup(now, limit);

        reach_source_limit(&mut limiter, &mut tunnel, now, SRC);
        take_cookie(&mut limiter, &mut tunnel, now, SRC);
        for _ in 0..COOKIE_LIMIT {
            assert_eq!(send(&mut limiter, &mut tunnel, now, SRC), Verdict::Accept);
        }
        assert!(limiter.counts.total >= limit);
        assert_eq!(send(&mut limiter, &mut tunnel, now, SRC), Verdict::Drop);

        // A handshake without a valid cookie still gets a cookie reply.
        let other_port = SocketAddr::new(SRC.ip(), SRC.port() + 1);
        assert!(matches!(
            send(&mut limiter, &mut tunnel, now, other_port),
            Verdict::CookieReply { .. }
        ));

        // A new period resets the limit.
        let later = now + PERIOD;
        assert_eq!(send(&mut limiter, &mut tunnel, later, SRC), Verdict::Accept);
    }

    #[test]
    fn below_the_global_limit_a_source_with_a_cookie_is_never_dropped() {
        let now = Instant::now();
        let (mut tunnel, mut limiter) = setup(now, HIGH_LIMIT);

        reach_source_limit(&mut limiter, &mut tunnel, now, SRC);
        take_cookie(&mut limiter, &mut tunnel, now, SRC);
        for _ in 0..3 * COOKIE_LIMIT {
            assert_eq!(send(&mut limiter, &mut tunnel, now, SRC), Verdict::Accept);
        }
    }

    #[test]
    fn the_addresses_of_one_ipv6_prefix_are_one_source() {
        let now = Instant::now();
        let (mut tunnel, mut limiter) = setup(now, HIGH_LIMIT);
        let address = |prefix: u16, host: u16| {
            SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, prefix, 0, 0, 0, host)),
                51820,
            )
        };

        for host in 1..=SOURCE_LIMIT {
            let host = u16::try_from(host).unwrap();
            assert_eq!(
                send(&mut limiter, &mut tunnel, now, address(1, host)),
                Verdict::Accept
            );
        }
        assert!(matches!(
            send(&mut limiter, &mut tunnel, now, address(1, 1000)),
            Verdict::CookieReply { .. }
        ));
        assert_eq!(
            send(&mut limiter, &mut tunnel, now, address(2, 1)),
            Verdict::Accept
        );
    }

    #[test]
    fn an_ipv4_mapped_address_is_the_same_source_as_its_ipv4_address() {
        let now = Instant::now();
        let (mut tunnel, mut limiter) = setup(now, HIGH_LIMIT);
        let IpAddr::V4(ip) = SRC.ip() else {
            unreachable!("SRC is an IPv4 address");
        };
        let mapped = SocketAddr::new(IpAddr::V6(ip.to_ipv6_mapped()), SRC.port());

        reach_source_limit(&mut limiter, &mut tunnel, now, SRC);
        assert!(matches!(
            send(&mut limiter, &mut tunnel, now, mapped),
            Verdict::CookieReply { .. }
        ));
        // It also gets the same cookie.
        assert_eq!(limiter.cookie(now, mapped), limiter.cookie(now, SRC));
    }

    #[test]
    fn a_flood_from_many_sources_with_a_cookie_does_not_drop_a_new_peer() {
        let now = Instant::now();
        let (mut tunnel, mut limiter) = setup(now, LOW_LIMIT);
        let message = tunnel.initiate_session(now).unwrap().to_vec();
        let low_limit = u32::try_from(LOW_LIMIT).unwrap();
        flood_without_cookie(&mut limiter, now, &message, low_limit);
        let mut send_with_cookie = |src: SocketAddr| {
            let mut message = with_cookie(&limiter, now, &message, src);
            limiter.verify(now, src, &mut message).unwrap()
        };

        // Sources with a cookie take `limit` more places, and one more source
        // reaches the cookie limit.
        for n in low_limit + 1..=2 * low_limit {
            assert_eq!(send_with_cookie(ipv4_source(n)), Verdict::Accept);
        }
        let flooder = ipv4_source(2 * low_limit + 1);
        for _ in 0..COOKIE_LIMIT {
            assert_eq!(send_with_cookie(flooder), Verdict::Accept);
        }
        assert_eq!(send_with_cookie(flooder), Verdict::Drop);

        // A new peer with a cookie still passes.
        assert_eq!(
            send_with_cookie(ipv4_source(2 * low_limit + 2)),
            Verdict::Accept
        );
    }

    #[test]
    fn a_handshake_with_a_cookie_from_a_source_that_the_map_cannot_hold_is_dropped() {
        let now = Instant::now();
        let (mut tunnel, mut limiter) = setup(now, LOW_LIMIT);
        let message = tunnel.initiate_session(now).unwrap().to_vec();
        let low_limit = u32::try_from(LOW_LIMIT).unwrap();
        assert_eq!(
            limiter.counts.max_sources,
            low_limit as usize + COOKIE_SOURCES
        );
        // A small room for sources with a cookie keeps the test short.
        let room = 2;
        limiter.counts = Counts::new(now, (low_limit + room) as usize);
        let capacity = limiter.counts.sources.capacity();

        // The flood without a cookie leaves the room free.
        flood_without_cookie(&mut limiter, now, &message, low_limit);
        let held = ipv4_source(low_limit + 1);
        for src in [held, ipv4_source(low_limit + 2)] {
            let mut message = with_cookie(&limiter, now, &message, src);
            assert_eq!(limiter.verify(now, src, &mut message), Ok(Verdict::Accept));
        }
        assert!(limiter.counts.is_full());

        let new = ipv4_source(1000);
        let mut message_with_cookie = with_cookie(&limiter, now, &message, new);
        assert_eq!(
            limiter.verify(now, new, &mut message_with_cookie),
            Ok(Verdict::Drop)
        );
        assert!(matches!(
            limiter.verify(now, new, &mut message.clone()),
            Ok(Verdict::CookieReply { .. })
        ));
        let mut message = with_cookie(&limiter, now, &message, held);
        assert_eq!(limiter.verify(now, held, &mut message), Ok(Verdict::Accept));
        assert_eq!(limiter.counts.sources.len(), limiter.counts.max_sources);
        assert_eq!(limiter.counts.sources.capacity(), capacity);
    }

    #[test]
    fn a_period_lasts_one_second_from_its_start() {
        let now = Instant::now();
        let (mut tunnel, mut limiter) = setup(now, HIGH_LIMIT);
        let at = |millis| now + Duration::from_millis(millis);

        reach_source_limit(&mut limiter, &mut tunnel, at(0), SRC);
        assert!(matches!(
            send(&mut limiter, &mut tunnel, at(500), SRC),
            Verdict::CookieReply { .. }
        ));
        // The first handshake after one second starts a new period.
        reach_source_limit(&mut limiter, &mut tunnel, at(1100), SRC);
        assert!(matches!(
            send(&mut limiter, &mut tunnel, at(1600), SRC),
            Verdict::CookieReply { .. }
        ));
        assert_eq!(
            send(&mut limiter, &mut tunnel, at(2100), SRC),
            Verdict::Accept
        );
    }

    #[test]
    fn a_source_is_an_ipv4_address_or_an_ipv6_prefix() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(source_of(ip("192.0.2.1")), ip("192.0.2.1"));
        assert_eq!(source_of(ip("::ffff:192.0.2.1")), ip("192.0.2.1"));
        assert_eq!(source_of(ip("2001:db8:1:2:3:4:5:6")), ip("2001:db8:1:2::"));
        assert_eq!(
            source_of(ip("2001:db8:1:2:ffff::1")),
            source_of(ip("2001:db8:1:2::2"))
        );
        assert_ne!(
            source_of(ip("2001:db8:1:2::1")),
            source_of(ip("2001:db8:1:3::1"))
        );
    }

    #[test]
    fn the_cookie_changes_with_the_interval() {
        let now = Instant::now();
        let (_, limiter) = setup(now, LOW_LIMIT);
        let cookie = limiter.cookie(now, SRC);
        assert_eq!(
            limiter.cookie(now + COOKIE_INTERVAL - Duration::from_millis(1), SRC),
            cookie
        );
        assert_ne!(limiter.cookie(now + COOKIE_INTERVAL, SRC), cookie);
    }

    #[test]
    fn each_cookie_reply_has_a_new_nonce() {
        let now = Instant::now();
        let (_, mut limiter) = setup(now, LOW_LIMIT);
        assert_ne!(limiter.next_nonce(), limiter.next_nonce());
    }
}
