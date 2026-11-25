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

//! A pool of fixed-size byte buffers for packet processing.
//!
//! A packet path needs one buffer for each packet. A [`BufferPool`] keeps the buffers that the
//! program no longer uses and gives them out again. Thus the program does not allocate a buffer for
//! each packet.
//!
//! - [`BufferPool::get`] returns a [`PooledBuf`]. When the [`PooledBuf`] drops, the pool gets the
//!   buffer back.
//! - If the pool has no free buffer, [`BufferPool::get`] allocates a new one. The pool keeps a
//!   limited number of free buffers and releases the others to the allocator.
//! - A new [`PooledBuf`] has all bytes of the buffer size. [`PooledBuf::truncate`] makes it
//!   shorter, for example to the length of a received datagram.
//! - [`BufferPool::get_copy`] returns a buffer that holds a copy of a slice.
//! - A buffer that the pool gives out again contains the data of its last owner. Do not keep key
//!   material in a pooled buffer.
//! - A [`PacketBuf`] holds a packet in a [`PooledBuf`], with room in front of the packet and after
//!   it. It adds and removes headers and trailers without a copy of the packet.
//!
//! # Example
//!
//! ```
//! use scion_sdk_buffer_pool::BufferPool;
//!
//! let pool = BufferPool::new(2048, 64);
//!
//! let mut buf = pool.get();
//! assert_eq!(buf.len(), 2048);
//! buf[..7].copy_from_slice(b"payload");
//! buf.truncate(7);
//! assert_eq!(&buf[..], b"payload");
//!
//! let copy = pool.get_copy(&buf).unwrap();
//! assert_eq!(&copy[..], b"payload");
//! ```

#![forbid(unsafe_code)]

mod packet;

use std::{
    fmt,
    ops::{Deref, DerefMut},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

pub use packet::{HeadroomTooShortError, PacketBuf, PacketTooShortError, TailroomTooShortError};

/// A pool of byte buffers of one fixed size.
///
/// The pool is cheap to clone. All clones use the same buffers.
#[derive(Clone)]
pub struct BufferPool {
    shared: Arc<Shared>,
}

impl BufferPool {
    /// Creates a pool for buffers of `buf_size` bytes. The pool keeps at most `max_idle` free
    /// buffers.
    #[must_use]
    pub fn new(buf_size: usize, max_idle: usize) -> Self {
        Self {
            shared: Arc::new(Shared {
                buf_size,
                max_idle,
                free: Mutex::new(Vec::with_capacity(max_idle)),
            }),
        }
    }

    /// Returns a buffer with all bytes of the buffer size.
    ///
    /// The method allocates a new buffer if the pool has no free buffer.
    #[must_use]
    pub fn get(&self) -> PooledBuf {
        let buf = self.shared.take();
        PooledBuf {
            len: buf.len(),
            buf,
            shared: self.shared.clone(),
        }
    }

    /// Returns a buffer that holds a copy of `data`.
    ///
    /// Returns [`BufferTooShortError`] if `data` is longer than the buffer size.
    pub fn get_copy(&self, data: &[u8]) -> Result<PooledBuf, BufferTooShortError> {
        let available = self.shared.buf_size;
        if data.len() > available {
            return Err(BufferTooShortError {
                needed: data.len(),
                available,
            });
        }
        let mut buf = self.get();
        buf.truncate(data.len());
        buf.copy_from_slice(data);
        Ok(buf)
    }
}

impl fmt::Debug for BufferPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BufferPool")
            .field("buf_size", &self.shared.buf_size)
            .field("max_idle", &self.shared.max_idle)
            .finish_non_exhaustive()
    }
}

/// The error of [`BufferPool::get_copy`] and [`PacketBuf::copy_with_room`] if the buffer size of
/// the pool is shorter than the operation needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the buffer has {available} bytes, but the operation needs {needed} bytes")]
#[non_exhaustive]
pub struct BufferTooShortError {
    /// The number of bytes that the operation needs.
    pub needed: usize,
    /// The buffer size.
    pub available: usize,
}

/// One buffer of a [`BufferPool`].
///
/// The buffer dereferences to its first `len` bytes. When the buffer drops, the pool gets it back.
pub struct PooledBuf {
    buf: Box<[u8]>,
    len: usize,
    shared: Arc<Shared>,
}

impl PooledBuf {
    /// Shortens the buffer to `len` bytes.
    ///
    /// The method has no effect if the buffer has `len` bytes or fewer.
    pub fn truncate(&mut self, len: usize) {
        self.len = self.len.min(len);
    }
}

impl Deref for PooledBuf {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl DerefMut for PooledBuf {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.buf[..self.len]
    }
}

impl fmt::Debug for PooledBuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PooledBuf")
            .field("len", &self.len)
            .field("buf_size", &self.buf.len())
            .finish_non_exhaustive()
    }
}

impl Drop for PooledBuf {
    fn drop(&mut self) {
        self.shared.put(std::mem::take(&mut self.buf));
    }
}

/// The state that all clones of a pool and all of its buffers share.
struct Shared {
    buf_size: usize,
    max_idle: usize,
    free: Mutex<Vec<Box<[u8]>>>,
}

impl Shared {
    /// Takes a free buffer, or allocates a new one.
    fn take(&self) -> Box<[u8]> {
        // A separate statement releases the lock before the allocation.
        let free = self.free().pop();
        free.unwrap_or_else(|| vec![0; self.buf_size].into_boxed_slice())
    }

    /// Puts a buffer on the free list, or releases it if the free list is full.
    fn put(&self, buf: Box<[u8]>) {
        let mut free = self.free();
        if free.len() < self.max_idle {
            free.push(buf);
        }
    }

    fn free(&self) -> MutexGuard<'_, Vec<Box<[u8]>>> {
        // No operation can panic while it holds the lock, so the list is always consistent.
        self.free.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use std::thread;

    use super::*;

    fn allocation(buf: &PooledBuf) -> *const u8 {
        buf.buf.as_ptr()
    }

    fn idle(pool: &BufferPool) -> usize {
        pool.shared.free().len()
    }

    #[test]
    fn get_after_drop_returns_the_same_allocation() {
        let pool = BufferPool::new(4096, 1);
        for i in 0..10 {
            let mut first = pool.get();
            let address = allocation(&first);
            let data = format!("packet {i}");
            first[..data.len()].copy_from_slice(data.as_bytes());
            first.truncate(data.len());
            // A buffer that drops on another thread also goes back to the pool.
            thread::spawn(move || drop(first)).join().unwrap();

            let second = pool.get();
            assert_eq!(allocation(&second), address);
            assert_eq!(second.len(), 4096, "a reused buffer has the full size");
            assert_eq!(
                &second[..data.len()],
                data.as_bytes(),
                "a reused buffer keeps the old bytes"
            );

            // The pool holds no free buffer while `second` is alive, so this allocates.
            let third = pool.get();
            assert_ne!(allocation(&third), address);
        }
    }

    #[test]
    fn a_full_free_list_releases_the_buffer() {
        let pool = BufferPool::new(64, 2);
        let buffers: Vec<_> = (0..3).map(|_| pool.get()).collect();
        drop(buffers);
        assert_eq!(idle(&pool), 2);
    }

    #[test]
    fn truncate_shortens_the_buffer() {
        let pool = BufferPool::new(16, 1);
        let mut buf = pool.get();
        assert_eq!(buf.len(), 16);

        buf.truncate(4);
        assert_eq!(buf.len(), 4);
        buf.truncate(8);
        assert_eq!(buf.len(), 4, "truncate does not make the buffer longer");

        buf.copy_from_slice(b"data");
        assert_eq!(&buf[..], b"data");
    }

    #[test]
    fn get_copy_copies_data_that_fits() {
        let pool = BufferPool::new(4, 1);
        assert_eq!(&pool.get_copy(b"ab").unwrap()[..], b"ab");
        assert_eq!(&pool.get_copy(b"abcd").unwrap()[..], b"abcd");
        assert_eq!(
            pool.get_copy(b"abcde").unwrap_err(),
            BufferTooShortError {
                needed: 5,
                available: 4
            }
        );
    }
}
