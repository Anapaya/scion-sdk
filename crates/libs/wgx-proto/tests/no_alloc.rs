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

//! Tests that a tunnel and `RateLimiter::verify` reach the heap nowhere.
//!
//! A `TunnelState` and `RateLimiter::verify` allocate no buffer: the caller
//! owns every buffer, and they work in it. A global allocator that counts
//! holds that promise to account.
//!
//! The file holds one test, so no other test can add to the count. The test
//! itself allocates nowhere either: it moves bytes between fixed arrays.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant, SystemTime},
};

use wgx_proto::{
    PAYLOAD_OFFSET, RecvAction, SendAction, TimerAction, TunnelConfig, TunnelState,
    handshake::{StaticKeypair, peer_identity},
    rate_limiter::{RateLimiter, SOURCE_LIMIT, Verdict},
    timers::{KEEPALIVE_TIMEOUT, REKEY_AFTER_TIME, REKEY_TIMEOUT},
    wire::{Message, parse},
};
use x25519_dalek::StaticSecret;

/// The number of allocations since the start of the test binary.
static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);

/// The system allocator, with a counter in front of it.
struct Counting;

// SAFETY: every method passes its arguments straight to the system allocator,
// which holds the contract of the trait. The counter adds no state that the
// allocator reads.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

fn count() -> usize {
    ALLOCATIONS.load(Ordering::Relaxed)
}

const MTU: usize = 1500;

/// The address that the rate limiter sees as the source of the initiator.
const SRC: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 51820));

/// Carries the message in `buffer[..len]` to `peer`, and returns what the peer
/// answers with.
fn deliver(peer: &mut TunnelState, now: Instant, buffer: &mut [u8], len: usize) -> RecvAction {
    peer.recv_from_net(now, &mut buffer[..len])
        .expect("the peer accepts the message")
}

#[test]
fn a_tunnel_reaches_the_heap_nowhere() {
    let now = Instant::now();
    let wall_clock = SystemTime::now();
    let initiator_keypair = StaticKeypair::new(StaticSecret::random());
    let responder_keypair = StaticKeypair::new(StaticSecret::random());
    let initiator_public = *initiator_keypair.public();
    let responder_public = *responder_keypair.public();
    let responder_identity = responder_keypair.clone();
    let mut rate_limiter =
        RateLimiter::new(&responder_public, 100, now).expect("the limit is valid");

    let before_build = count();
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
        wall_clock,
    );
    let mut responder = TunnelState::new(
        TunnelConfig {
            static_keypair: responder_keypair,
            peer_static_public: initiator_public,
            preshared_key: None,
            peer_sockaddr: None,
            index: 2,
            persistent_keepalive: None,
        },
        now,
        wall_clock,
    );
    let after_build = count();

    let mut buffer = [0u8; MTU];

    // Everything from here on is what a tunnel does for as long as it lives.
    let before = count();

    // The payload of the caller starts a handshake.
    let SendAction::Handshake { initiation } = initiator
        .send_to_net(now, &mut buffer, 0)
        .expect("the send succeeds")
    else {
        panic!("expected a handshake initiation");
    };
    let len = initiation.len();
    buffer[..len].copy_from_slice(initiation);

    // A responder that serves many peers checks the initiation and reads the
    // identity of the initiator before it picks a tunnel.
    assert_eq!(
        rate_limiter.verify(now, SRC, &mut buffer[..len]),
        Ok(Verdict::Accept)
    );
    let Ok(Message::HandshakeInit(message)) = parse(&mut buffer[..len]) else {
        panic!("expected a handshake initiation");
    };
    let identity = peer_identity(&responder_identity, message).expect("the identity opens");
    assert_eq!(&identity.peer_static_public, initiator_public.as_bytes());

    let RecvAction::Send { len } = deliver(&mut responder, now, &mut buffer, len) else {
        panic!("expected a handshake response");
    };
    let RecvAction::Send { len } = deliver(&mut initiator, now, &mut buffer, usize::from(len))
    else {
        panic!("expected a keepalive");
    };
    let RecvAction::Data { len: 0, .. } =
        deliver(&mut responder, now, &mut buffer, usize::from(len))
    else {
        panic!("expected an empty payload");
    };

    // The session carries a payload from the initiator.
    let sent = now + Duration::from_secs(1);
    let payload = [0xa5u8; 1000];
    buffer[PAYLOAD_OFFSET..PAYLOAD_OFFSET + payload.len()].copy_from_slice(&payload);
    let SendAction::Send { len } = initiator
        .send_to_net(sent, &mut buffer, 1000)
        .expect("the session carries the payload")
    else {
        panic!("expected a data message");
    };
    let RecvAction::Data { offset, len } =
        deliver(&mut responder, sent, &mut buffer, usize::from(len))
    else {
        panic!("expected a payload");
    };
    assert_eq!(
        &buffer[usize::from(offset)..usize::from(offset) + usize::from(len)],
        &payload[..]
    );

    // The responder heard data and sent nothing back, so its timers answer
    // the silence with a keepalive.
    let quiet = sent + KEEPALIVE_TIMEOUT;
    let TimerAction::Send { len } = responder
        .update_timers(quiet, &mut buffer)
        .expect("the timers run")
    else {
        panic!("expected a keepalive");
    };
    let RecvAction::Data { len: 0, .. } =
        deliver(&mut initiator, quiet, &mut buffer, usize::from(len))
    else {
        panic!("expected an empty payload");
    };

    // The session carries a payload back.
    let back = quiet + Duration::from_secs(1);
    buffer[PAYLOAD_OFFSET..PAYLOAD_OFFSET + payload.len()].copy_from_slice(&payload);
    let SendAction::Send { len } = responder
        .send_to_net(back, &mut buffer, 1000)
        .expect("the session carries the payload")
    else {
        panic!("expected a data message");
    };
    let RecvAction::Data { offset, len } =
        deliver(&mut initiator, back, &mut buffer, usize::from(len))
    else {
        panic!("expected a payload");
    };
    assert_eq!(
        &buffer[usize::from(offset)..usize::from(offset) + usize::from(len)],
        &payload[..]
    );

    // The timers start the next handshake.
    let rekey = now + REKEY_AFTER_TIME;
    let TimerAction::Send { len } = initiator
        .update_timers(rekey, &mut buffer)
        .expect("the timers run")
    else {
        panic!("expected a handshake initiation");
    };
    let len = usize::from(len);

    // Copies of the initiation bring its source to the source limit, so the
    // responder answers the next copy with a cookie reply. The first copy also
    // starts a new period.
    for _ in 0..SOURCE_LIMIT {
        assert_eq!(
            rate_limiter.verify(rekey, SRC, &mut buffer[..len]),
            Ok(Verdict::Accept)
        );
    }
    let Ok(Verdict::CookieReply { len }) = rate_limiter.verify(rekey, SRC, &mut buffer[..len])
    else {
        panic!("expected a cookie reply");
    };
    let RecvAction::Nothing = deliver(&mut initiator, rekey, &mut buffer, usize::from(len)) else {
        panic!("expected the initiator to consume the cookie reply");
    };

    // The repeated initiation carries the cookie and passes.
    let retry = rekey + REKEY_TIMEOUT;
    let TimerAction::Send { len } = initiator
        .update_timers(retry, &mut buffer)
        .expect("the timers run")
    else {
        panic!("expected a handshake initiation");
    };
    let len = usize::from(len);
    assert_eq!(
        rate_limiter.verify(retry, SRC, &mut buffer[..len]),
        Ok(Verdict::Accept)
    );
    let RecvAction::Send { .. } = deliver(&mut responder, retry, &mut buffer, len) else {
        panic!("expected a handshake response");
    };

    let after = count();

    assert_eq!(
        after - before,
        0,
        "a tunnel allocated {} times: handshake, cookie, data, and timers must reach no heap",
        after - before
    );
    // The constructor is measured on its own, because a caller pays it once
    // per tunnel and not once per packet.
    assert_eq!(
        after_build - before_build,
        0,
        "building two tunnels allocated {} times",
        after_build - before_build
    );
}
