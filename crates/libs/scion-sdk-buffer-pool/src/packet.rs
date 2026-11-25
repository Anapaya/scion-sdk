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

//! A packet in a pooled buffer, with room in front of it and after it.

use std::{
    fmt,
    ops::{Deref, DerefMut},
};

use crate::{BufferPool, BufferTooShortError, PooledBuf};

/// A packet in a [`PooledBuf`], with headroom in front of the packet and tailroom after it.
///
/// A packet path often removes a header from the front of a packet, or adds a header in front of
/// it or a trailer after it. A `PacketBuf` does these steps in its buffer, without a copy of the
/// packet:
///
/// - [`PacketBuf::release_to_headroom`] removes bytes from the front of the packet. The bytes
///   become headroom.
/// - [`PacketBuf::take_headroom`] adds bytes of the headroom to the front of the packet.
/// - [`PacketBuf::release_to_tailroom`] removes bytes from the end of the packet. The bytes become
///   tailroom.
/// - [`PacketBuf::take_tailroom`] adds bytes of the tailroom to the end of the packet.
/// - [`PacketBuf::keep`] removes bytes from both ends of the packet in one step.
///
/// If the buffer has not enough bytes for an operation, the operation returns an error and does not
/// change the packet.
///
/// The `PacketBuf` dereferences to the packet. When the `PacketBuf` drops, the pool gets the
/// buffer back.
///
/// The headroom and the tailroom contain old data of the last owner of the buffer.
/// [`PacketBuf::new`] keeps the bytes of the `PooledBuf` as the packet, so the packet also contains
/// old data if the caller did not write it.
///
/// # Example
///
/// ```
/// use scion_sdk_buffer_pool::{BufferPool, PacketBuf};
///
/// let pool = BufferPool::new(64, 1);
///
/// // Keep 4 bytes for a header and at least 2 bytes for a trailer.
/// let mut packet = PacketBuf::copy_with_room(&pool, 4, b"payload", 2)?;
/// packet.take_headroom(4)?.copy_from_slice(b"head");
/// packet.take_tailroom(2)?.copy_from_slice(b"tl");
/// assert_eq!(&packet[..], b"headpayloadtl");
///
/// packet.release_to_headroom(4)?;
/// packet.release_to_tailroom(2)?;
/// assert_eq!(&packet[..], b"payload");
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct PacketBuf {
    /// The buffer. `start` and `end` mark the packet in it.
    buf: PooledBuf,
    /// The start of the packet in the buffer, which is also the length of the headroom.
    start: usize,
    /// The end of the packet in the buffer.
    end: usize,
}

impl PacketBuf {
    /// Returns a packet that holds the bytes of `buf`, with no headroom. The tailroom is the rest
    /// of the buffer.
    #[must_use]
    pub fn new(mut buf: PooledBuf) -> Self {
        let end = buf.len;
        // Make the bytes after the end of the packet available as tailroom.
        buf.len = buf.buf.len();
        Self { buf, start: 0, end }
    }

    /// Returns a packet from `pool` that holds a copy of `data` after `headroom` bytes, with at
    /// least `min_tailroom` bytes of tailroom. The tailroom is the rest of the buffer.
    ///
    /// Returns [`BufferTooShortError`] if `headroom`, `data` and `min_tailroom` together are
    /// longer than the buffer size of the pool.
    pub fn copy_with_room(
        pool: &BufferPool,
        headroom: usize,
        data: &[u8],
        min_tailroom: usize,
    ) -> Result<Self, BufferTooShortError> {
        let needed = headroom
            .saturating_add(data.len())
            .saturating_add(min_tailroom);
        let available = pool.shared.buf_size;
        if needed > available {
            return Err(BufferTooShortError { needed, available });
        }
        let mut packet = Self {
            buf: pool.get(),
            start: headroom,
            end: headroom + data.len(),
        };
        packet.copy_from_slice(data);
        Ok(packet)
    }

    /// Returns the length of the headroom in front of the packet.
    #[must_use]
    pub fn headroom(&self) -> usize {
        self.start
    }

    /// Returns the length of the tailroom after the packet.
    #[must_use]
    pub fn tailroom(&self) -> usize {
        self.buf.len() - self.end
    }

    /// Removes `len` bytes from the front of the packet. The removed bytes become headroom.
    ///
    /// Returns [`PacketTooShortError`] if the packet has fewer than `len` bytes.
    pub fn release_to_headroom(&mut self, len: usize) -> Result<(), PacketTooShortError> {
        let available = self.len();
        if len > available {
            return Err(PacketTooShortError {
                needed: len,
                available,
            });
        }
        self.start += len;
        Ok(())
    }

    /// Adds `len` bytes of the headroom to the front of the packet and returns them.
    ///
    /// The returned bytes contain old data, so the caller must write all of them. Returns
    /// [`HeadroomTooShortError`] if the headroom has fewer than `len` bytes.
    #[must_use = "the packet now starts with old data that the caller must write"]
    pub fn take_headroom(&mut self, len: usize) -> Result<&mut [u8], HeadroomTooShortError> {
        let available = self.headroom();
        if len > available {
            return Err(HeadroomTooShortError {
                needed: len,
                available,
            });
        }
        self.start -= len;
        Ok(&mut self.buf[self.start..self.start + len])
    }

    /// Removes `len` bytes from the end of the packet. The removed bytes become tailroom.
    ///
    /// Returns [`PacketTooShortError`] if the packet has fewer than `len` bytes.
    pub fn release_to_tailroom(&mut self, len: usize) -> Result<(), PacketTooShortError> {
        let available = self.len();
        if len > available {
            return Err(PacketTooShortError {
                needed: len,
                available,
            });
        }
        self.end -= len;
        Ok(())
    }

    /// Keeps the `len` bytes at `offset` in the packet and removes the other bytes. The bytes in
    /// front of `offset` become headroom, and the bytes after the kept bytes become tailroom.
    ///
    /// Returns [`PacketTooShortError`] if the packet has fewer than `offset` and `len` bytes
    /// together.
    pub fn keep(&mut self, offset: usize, len: usize) -> Result<(), PacketTooShortError> {
        let needed = offset.saturating_add(len);
        let available = self.len();
        if needed > available {
            return Err(PacketTooShortError { needed, available });
        }
        self.start += offset;
        self.end = self.start + len;
        Ok(())
    }

    /// Adds `len` bytes of the tailroom to the end of the packet and returns them.
    ///
    /// The returned bytes contain old data, so the caller must write all of them. Returns
    /// [`TailroomTooShortError`] if the tailroom has fewer than `len` bytes.
    #[must_use = "the packet now ends with old data that the caller must write"]
    pub fn take_tailroom(&mut self, len: usize) -> Result<&mut [u8], TailroomTooShortError> {
        let available = self.tailroom();
        if len > available {
            return Err(TailroomTooShortError {
                needed: len,
                available,
            });
        }
        let old_end = self.end;
        self.end += len;
        Ok(&mut self.buf[old_end..self.end])
    }
}

impl From<PooledBuf> for PacketBuf {
    fn from(buf: PooledBuf) -> Self {
        Self::new(buf)
    }
}

impl Deref for PacketBuf {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.buf[self.start..self.end]
    }
}

impl DerefMut for PacketBuf {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.buf[self.start..self.end]
    }
}

impl fmt::Debug for PacketBuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PacketBuf")
            .field("len", &self.len())
            .field("headroom", &self.headroom())
            .field("tailroom", &self.tailroom())
            .finish_non_exhaustive()
    }
}

/// The error of [`PacketBuf::take_headroom`] if the headroom is shorter than the operation needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the headroom has {available} bytes, but the operation needs {needed} bytes")]
#[non_exhaustive]
pub struct HeadroomTooShortError {
    /// The number of bytes that the operation needs.
    pub needed: usize,
    /// The length of the headroom.
    pub available: usize,
}

/// The error of [`PacketBuf::take_tailroom`] if the tailroom is shorter than the operation needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the tailroom has {available} bytes, but the operation needs {needed} bytes")]
#[non_exhaustive]
pub struct TailroomTooShortError {
    /// The number of bytes that the operation needs.
    pub needed: usize,
    /// The length of the tailroom.
    pub available: usize,
}

/// The error of [`PacketBuf::release_to_headroom`], [`PacketBuf::release_to_tailroom`] and
/// [`PacketBuf::keep`] if the packet is shorter than the operation needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the packet has {available} bytes, but the operation needs {needed} bytes")]
#[non_exhaustive]
pub struct PacketTooShortError {
    /// The number of bytes that the operation needs.
    pub needed: usize,
    /// The length of the packet.
    pub available: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_holds_the_whole_buffer() {
        let pool = BufferPool::new(16, 1);
        let packet = PacketBuf::new(pool.get());
        assert_eq!(packet.len(), 16);
        assert_eq!(packet.headroom(), 0);
        assert_eq!(packet.tailroom(), 0);
    }

    #[test]
    fn new_keeps_the_rest_of_the_buffer_as_tailroom() {
        let pool = BufferPool::new(16, 1);
        let packet = PacketBuf::from(pool.get_copy(b"data").unwrap());
        assert_eq!(&packet[..], b"data");
        assert_eq!(packet.headroom(), 0);
        assert_eq!(packet.tailroom(), 12);

        let copy = PacketBuf::copy_with_room(&pool, 0, b"data", 0).unwrap();
        assert_eq!(copy.tailroom(), packet.tailroom());
    }

    #[test]
    fn copy_with_room_copies_data_that_fits() {
        let pool = BufferPool::new(8, 1);
        let packet = PacketBuf::copy_with_room(&pool, 2, b"abcd", 2).unwrap();
        assert_eq!(&packet[..], b"abcd");
        assert_eq!(packet.headroom(), 2);
        assert_eq!(packet.tailroom(), 2);
        drop(packet);

        assert_eq!(
            PacketBuf::copy_with_room(&pool, 3, b"abcd", 2).unwrap_err(),
            BufferTooShortError {
                needed: 9,
                available: 8
            }
        );
        assert_eq!(
            PacketBuf::copy_with_room(&pool, usize::MAX, b"a", 0).unwrap_err(),
            BufferTooShortError {
                needed: usize::MAX,
                available: 8
            }
        );
    }

    #[test]
    fn copy_with_room_checks_the_size_before_it_takes_a_buffer() {
        let pool = BufferPool::new(8, 1);
        assert!(PacketBuf::copy_with_room(&pool, 0, &[0; 9], 0).is_err());
        assert_eq!(pool.shared.free().len(), 0, "the pool allocated a buffer");
    }

    #[test]
    fn release_to_headroom_and_take_headroom_move_the_start_of_the_packet() {
        let pool = BufferPool::new(16, 1);
        let mut packet = PacketBuf::from(pool.get_copy(b"headpayload").unwrap());

        packet.release_to_headroom(4).unwrap();
        assert_eq!(&packet[..], b"payload");
        assert_eq!(packet.headroom(), 4);

        packet.take_headroom(2).unwrap().copy_from_slice(b"HD");
        assert_eq!(&packet[..], b"HDpayload");
        assert_eq!(packet.headroom(), 2);
    }

    #[test]
    fn release_to_tailroom_and_take_tailroom_move_the_end_of_the_packet() {
        let pool = BufferPool::new(16, 1);
        let mut packet = PacketBuf::from(pool.get_copy(b"payloadtrailer").unwrap());

        packet.release_to_tailroom(7).unwrap();
        assert_eq!(&packet[..], b"payload");
        assert_eq!(packet.tailroom(), 9);

        packet.take_tailroom(2).unwrap().copy_from_slice(b"TL");
        assert_eq!(&packet[..], b"payloadTL");
        assert_eq!(packet.tailroom(), 7);
    }

    #[test]
    fn keep_moves_both_ends_of_the_packet() {
        let pool = BufferPool::new(16, 1);
        let mut packet = PacketBuf::from(pool.get_copy(b"headpayloadpad").unwrap());

        packet.keep(4, 7).unwrap();
        assert_eq!(&packet[..], b"payload");
        assert_eq!(packet.headroom(), 4);
        assert_eq!(packet.tailroom(), 5);

        packet.keep(0, 7).unwrap();
        assert_eq!(&packet[..], b"payload");
    }

    #[test]
    fn copy_with_room_keeps_the_rest_of_the_buffer_as_tailroom() {
        let pool = BufferPool::new(16, 1);
        let mut packet = PacketBuf::copy_with_room(&pool, 2, b"data", 2).unwrap();
        assert_eq!(packet.tailroom(), 10);

        packet.take_tailroom(10).unwrap().fill(0);
        assert_eq!(packet.len(), 14);
    }

    #[test]
    fn an_operation_without_enough_bytes_does_not_change_the_packet() {
        let pool = BufferPool::new(9, 1);
        let mut packet = PacketBuf::copy_with_room(&pool, 2, b"data", 3).unwrap();

        let too_short = PacketTooShortError {
            needed: 5,
            available: 4,
        };
        assert_eq!(packet.release_to_headroom(5).unwrap_err(), too_short);
        assert_eq!(packet.release_to_tailroom(5).unwrap_err(), too_short);
        assert_eq!(packet.keep(3, 2).unwrap_err(), too_short);
        assert_eq!(
            packet.keep(usize::MAX, 1).unwrap_err(),
            PacketTooShortError {
                needed: usize::MAX,
                available: 4
            }
        );
        assert_eq!(
            packet.take_headroom(3).unwrap_err(),
            HeadroomTooShortError {
                needed: 3,
                available: 2
            }
        );
        assert_eq!(
            packet.take_tailroom(4).unwrap_err(),
            TailroomTooShortError {
                needed: 4,
                available: 3
            }
        );

        assert_eq!(&packet[..], b"data");
        assert_eq!(packet.headroom(), 2);
        assert_eq!(packet.tailroom(), 3);
    }

    #[test]
    fn the_error_names_the_lengths() {
        let error = PacketTooShortError {
            needed: 5,
            available: 4,
        };
        assert_eq!(
            error.to_string(),
            "the packet has 4 bytes, but the operation needs 5 bytes"
        );
    }

    #[test]
    fn a_dropped_packet_gives_the_buffer_back_to_the_pool() {
        let pool = BufferPool::new(16, 1);
        let packet = PacketBuf::copy_with_room(&pool, 2, b"data", 2).unwrap();
        let address = packet.buf.as_ptr();
        drop(packet);

        let buf = pool.get();
        assert_eq!(buf.as_ptr(), address);
        assert_eq!(buf.len(), 16, "the reused buffer has the full size");
    }
}
