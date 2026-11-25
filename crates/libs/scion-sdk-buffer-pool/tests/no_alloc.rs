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

//! Checks that a pool in steady state makes no heap allocation. Steady state starts after a
//! warm-up that creates all buffers.
//!
//! A global allocator counts the allocations of the current thread. It applies to the whole test
//! binary, so this test has its own file.

#![allow(missing_docs)]

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
};

use scion_sdk_buffer_pool::{BufferPool, PacketBuf};

struct CountingAllocator;

thread_local! {
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
}

// SAFETY: The allocator forwards every call to `System` and only counts the allocations.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.with(|count| count.set(count.get() + 1));
        // SAFETY: The caller upholds the contract of `GlobalAlloc::alloc`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.with(|count| count.set(count.get() + 1));
        // SAFETY: The caller upholds the contract of `GlobalAlloc::alloc_zeroed`.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCATIONS.with(|count| count.set(count.get() + 1));
        // SAFETY: The caller upholds the contract of `GlobalAlloc::realloc`.
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: The caller upholds the contract of `GlobalAlloc::dealloc`.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: CountingAllocator = CountingAllocator;

fn allocations_of(f: impl FnOnce()) -> usize {
    let before = ALLOCATIONS.with(Cell::get);
    f();
    ALLOCATIONS.with(Cell::get) - before
}

#[test]
fn steady_state_makes_no_allocation() {
    let pool = BufferPool::new(2048, 8);

    // Warm-up: the pool allocates 2 buffers.
    drop((pool.get(), pool.get()));

    let allocations = allocations_of(|| {
        for round in 0..1000u32 {
            let data = round.to_be_bytes();
            let first = pool.get_copy(&data).unwrap();
            let second = pool.get_copy(&first).unwrap();
            assert_eq!(&second[..], &data);
            drop((first, second));
        }
    });
    assert_eq!(allocations, 0, "the steady state allocated");
}

#[test]
fn steady_state_of_packet_bufs_makes_no_allocation() {
    const HEADER: &[u8] = b"head";
    let pool = BufferPool::new(2048, 8);

    // Warm-up: the pool allocates 1 buffer.
    drop(pool.get());

    let allocations = allocations_of(|| {
        for round in 0..1000u32 {
            let payload = round.to_be_bytes();

            // A header goes in front of a payload, as for a frame to the LAN.
            let mut packet = PacketBuf::copy_with_room(&pool, HEADER.len(), &payload, 0).unwrap();
            packet
                .take_headroom(HEADER.len())
                .unwrap()
                .copy_from_slice(HEADER);
            assert_eq!(&packet[HEADER.len()..], &payload);
            drop(packet);

            // A header goes away in front of a payload, as for a frame from the LAN.
            let mut frame = pool.get();
            frame[..HEADER.len()].copy_from_slice(HEADER);
            frame[HEADER.len()..HEADER.len() + payload.len()].copy_from_slice(&payload);
            frame.truncate(HEADER.len() + payload.len());
            let mut packet = PacketBuf::from(frame);
            packet.release_to_headroom(HEADER.len()).unwrap();
            assert_eq!(&packet[..], &payload);
            drop(packet);
        }
    });
    assert_eq!(allocations, 0, "the steady state allocated");
}
