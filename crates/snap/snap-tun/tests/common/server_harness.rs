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

use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::BytesMut;
use scion_sdk_buffer_pool::{BufferPool, PacketBuf};
use snap_tun::server::{HEADROOM, IncomingAction, SnapTunAuthorization, SnapTunServer, TAILROOM};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

pub(crate) const UDP_BUFFER_SIZE: usize = 65535;

/// Server harness that drives the SnapTunServer state machine
/// Uses real UDP socket for client-server communication and channels for tunnel interface
pub struct ServerHarness<T: SnapTunAuthorization> {
    server: Arc<tokio::sync::Mutex<SnapTunServer<T>>>,
    /// Real UDP socket for client-server network communication
    network_socket: Arc<tokio::net::UdpSocket>,
    /// Channel to send decrypted packets FROM server TO test
    tunnel_from_server_tx: mpsc::UnboundedSender<(BytesMut, SocketAddr)>,
    /// Channel to receive decrypted packets FROM server (for test to read)
    tunnel_from_server_rx: Arc<tokio::sync::Mutex<mpsc::UnboundedReceiver<(BytesMut, SocketAddr)>>>,
    /// Channel to receive packets FROM test TO server
    tunnel_to_server_rx: Arc<tokio::sync::Mutex<mpsc::UnboundedReceiver<(BytesMut, SocketAddr)>>>,
    /// Channel to send packets TO server tunnel (for test to write)
    tunnel_to_server_tx: mpsc::UnboundedSender<(BytesMut, SocketAddr)>,
    /// Cancellation token for shutdown
    cancel_token: CancellationToken,
    /// If set, the server sends each tunnel data packet twice.
    duplicate_data_packets: AtomicBool,
    /// The buffers of the server.
    pool: BufferPool,
}

impl<T: SnapTunAuthorization + 'static> ServerHarness<T> {
    /// Create a new server harness (does not start the I/O loop)
    pub async fn new(server: SnapTunServer<T>, bind_addr: SocketAddr) -> std::io::Result<Self> {
        let network_socket = Arc::new(tokio::net::UdpSocket::bind(bind_addr).await?);
        // Channel for packets FROM server TO test (decrypted)
        // Unbounded channels are acceptable in test infrastructure for simplicity
        #[allow(clippy::disallowed_methods)]
        let (from_server_tx, from_server_rx) = mpsc::unbounded_channel();
        // Channel for packets FROM test TO server (to be encrypted and sent)
        #[allow(clippy::disallowed_methods)]
        let (to_server_tx, to_server_rx) = mpsc::unbounded_channel();

        Ok(Self {
            server: Arc::new(tokio::sync::Mutex::new(server)),
            network_socket,
            tunnel_from_server_tx: from_server_tx,
            tunnel_from_server_rx: Arc::new(tokio::sync::Mutex::new(from_server_rx)),
            tunnel_to_server_rx: Arc::new(tokio::sync::Mutex::new(to_server_rx)),
            tunnel_to_server_tx: to_server_tx,
            cancel_token: CancellationToken::new(),
            duplicate_data_packets: AtomicBool::new(false),
            pool: super::test_helpers::server_pool(),
        })
    }

    /// Run the server I/O loop until cancelled
    pub async fn run(&self) {
        let mut timer = tokio::time::interval(Duration::from_millis(250));
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        let mut to_server_rx = self.tunnel_to_server_rx.lock().await;

        loop {
            let mut buf = self.pool.get();

            tokio::select! {
                _ = self.cancel_token.cancelled() => {
                    tracing::debug!("Server harness shutting down");
                    break;
                }

                // Handle incoming network packets
                result = self.network_socket.recv_from(&mut buf) => {
                    match result {
                        Ok((n, from)) => {
                            buf.truncate(n);
                            let mut server = self.server.lock().await;
                            match server.handle_incoming(Instant::now(), from, &mut buf) {
                                Ok(IncomingAction::Reply { len }) => {
                                    let _ = self.network_socket.send_to(&buf[..len], from).await;
                                }
                                Ok(IncomingAction::Forward { packet, .. }) => {
                                    let _ = self.tunnel_from_server_tx.send((BytesMut::from(&buf[packet]), from));
                                }
                                Ok(_) => {}
                                Err(e) => tracing::debug!(err=?e, "server rejected an incoming packet"),
                            }
                            while let Some((to, message)) = server.poll_transmit() {
                                self.send_data(&message, to).await;
                            }
                        }
                        Err(e) => {
                            tracing::error!("Error receiving from network socket: {}", e);
                        }
                    }
                }

                // Handle outgoing tunnel packets (from test to server)
                Some((packet, target_addr)) = to_server_rx.recv() => {
                    let buf = PacketBuf::copy_with_room(&self.pool, HEADROOM, &packet, TAILROOM)
                        .expect("the packet fits into a buffer");
                    let mut server = self.server.lock().await;
                    if let Err(e) = server.handle_outgoing(Instant::now(), target_addr, buf) {
                        tracing::debug!(err=?e, "server rejected an outgoing packet");
                    }
                    while let Some((to, message)) = server.poll_transmit() {
                        self.send_data(&message, to).await;
                    }
                }

                // Timer tick for keepalive/handshake
                _ = timer.tick() => {
                    let mut server = self.server.lock().await;
                    server.update_timers(Instant::now());
                    while let Some((to, message)) = server.poll_transmit() {
                        let _ = self.network_socket.send_to(&message, to).await;
                    }
                }
            }
        }
    }

    /// Sends a data message, twice if the harness duplicates data packets.
    async fn send_data(&self, message: &[u8], target_addr: SocketAddr) {
        let _ = self.network_socket.send_to(message, target_addr).await;
        if self.duplicate_data_packets.load(Ordering::Relaxed) {
            let _ = self.network_socket.send_to(message, target_addr).await;
        }
    }

    /// Makes the server send each tunnel data packet twice, like a network that duplicates
    /// packets.
    pub fn set_duplicate_data_packets(&self, duplicate: bool) {
        self.duplicate_data_packets
            .store(duplicate, Ordering::Relaxed);
    }

    /// Get cancellation token for shutdown
    pub fn cancel_token(&self) -> CancellationToken {
        self.cancel_token.clone()
    }

    /// Get the network socket address (for client to connect to)
    pub fn socket_addr(&self) -> SocketAddr {
        self.network_socket.local_addr().unwrap()
    }

    /// Send a packet to the tunnel (packets to send through server)
    pub fn send_to_tunnel(&self, packet: BytesMut, target_addr: SocketAddr) {
        let _ = self.tunnel_to_server_tx.send((packet, target_addr));
    }

    /// Receive a decrypted packet from the tunnel with timeout
    pub async fn recv_from_tunnel(&self, timeout: Duration) -> Option<(BytesMut, SocketAddr)> {
        tokio::time::timeout(timeout, async {
            self.tunnel_from_server_rx.lock().await.recv().await
        })
        .await
        .ok()
        .flatten()
    }
}
