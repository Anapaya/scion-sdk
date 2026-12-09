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
//! Gateway

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use prometheus::IntGauge;
use scion_sdk_buffer_pool::{BufferPool, PacketBuf};
use sciparse::{
    address::{addr::ScionAddr, host_addr::ScionHostAddr},
    core::{
        encode::{EncodeError, WireEncode},
        view::View as _,
    },
    dataplane_path::model::DpPath,
    identifier::isd_asn::IsdAsn,
    packet::{model::ScionScmpPacket, view::ScionPacketView},
    payload::scmp::{self, types::ScmpParameterProblemCode},
};
use snap_tun::{
    server::{
        BuildError, HEADROOM, IncomingAction, MAX_LIMIT, PendingBudget, ServerError,
        SnapTunAuthorization, SnapTunServer, TAILROOM,
    },
    udp_batch::{QueuePacketError, RecvBatchError, UdpBatchReceiver, UdpBatchSender},
};
use tokio::{net::UdpSocket, sync::mpsc::Receiver, time::interval};
use tokio_util::sync::CancellationToken;
use x25519_dalek::StaticSecret;

use crate::{
    dispatcher::Dispatcher,
    tunnel_gateway::{
        ObservedPacketDirection, ObservedPacketMeta, TunnelGatewayObserver,
        dispatcher::TunnelGatewayDispatcherReceiver,
        metrics::TunnelGatewayMetrics,
        packet_policy::{PacketPolicyError, inbound_datagram_check},
    },
};

// The size of the buffer for receiving and sending packets. This should be large
// enough to accommodate jumbo frames, which can be up to 9 KiB = 9216 Bytes.
pub(crate) const PACKET_BUF_SIZE: usize = 9216;
/// The largest SCION packet that fits into a datagram of the batch sender after encryption.
pub(crate) const MAX_PACKET_LEN: usize = PACKET_BUF_SIZE - HEADROOM - TAILROOM;
// The batch size for receiving and sending packets.
pub(crate) const BATCH_SIZE: usize = 64;
/// The number of handshakes in one second after which the server asks each
/// handshake for a cookie. This is the largest limit that the rate limiter takes.
pub(crate) const HANDSHAKE_LIMIT: u64 = MAX_LIMIT;
/// The number of bytes that all tunnels keep together while they wait for a session. This is
/// 2048 buffers of [`PACKET_BUF_SIZE`] bytes (18 MiB).
pub(crate) const MAX_PENDING_BYTES: usize = 2048 * PACKET_BUF_SIZE;

/// The tunnel gateway.
pub struct TunnelGateway<A, D, O: ?Sized> {
    /// The socket shared by the server (which in our case is just handling
    /// inbound traffic) and the dispatcher (which processes outbound traffic).
    socket: tokio::net::UdpSocket,
    static_server_secret: StaticSecret,
    authz: Arc<A>,
    pool: BufferPool,
    /// The receiving end of the outbound queue, containing SCION packets
    /// dispatched to endhosts. The first entry of the pair is the socket
    /// address that the packet should be sent to.
    outbound_queue: Receiver<(SocketAddr, PacketBuf)>,
    dispatcher: Arc<D>,
    observer: Arc<O>,
    metrics: TunnelGatewayMetrics,
}

impl<A, D, O: ?Sized> TunnelGateway<A, D, O>
where
    D: Dispatcher + 'static,
    A: SnapTunAuthorization + 'static,
    O: TunnelGatewayObserver<A::SessionData> + 'static,
{
    /// Create new tunnel gateway exposed on `socket`.
    pub fn new(
        socket: tokio::net::UdpSocket,
        static_server_secret: StaticSecret,
        authz: Arc<A>,
        dispatcher: Arc<D>,
        observer: Arc<O>,
        tun_dispatcher_rx: TunnelGatewayDispatcherReceiver,
        metrics: TunnelGatewayMetrics,
    ) -> Self {
        let TunnelGatewayDispatcherReceiver {
            pool,
            outbound_queue,
        } = tun_dispatcher_rx;
        Self {
            socket,
            static_server_secret,
            authz,
            pool,
            outbound_queue,
            dispatcher,
            observer,
            metrics,
        }
    }

    /// Encrypts an outbound packet, counts it and observes it.
    /// [`SnapTunServer::poll_transmit`] then gives out the message for
    /// `target`.
    ///
    /// `packet` is the SCION packet, with at least [`HEADROOM`] bytes of
    /// headroom and [`TAILROOM`] bytes of tailroom. The method counts and
    /// observes a packet that the tunnel keeps until it has a session at once.
    /// The gateway does not count the packet again when
    /// [`SnapTunServer::poll_transmit`] gives it out.
    fn handle_outgoing_packet(
        observer: &O,
        metrics: &TunnelGatewayMetrics,
        snaptun_srv: &mut SnapTunServer<A>,
        now: Instant,
        packet: PacketBuf,
        target: SocketAddr,
    ) {
        let packet_meta = Self::outbound_packet_meta(&packet);
        let session_data = match snaptun_srv.handle_outgoing(now, target, packet) {
            Ok(session_data) => session_data,
            Err(ServerError::QueueFull) => {
                metrics.dropped_packets.to_endhost_tunnel_queue_full.inc();
                return;
            }
            Err(ServerError::Unconfirmed) => {
                metrics.dropped_packets.to_endhost_tunnel_unconfirmed.inc();
                return;
            }
            Err(ServerError::NoTunnel) => {
                metrics.dropped_packets.to_endhost_no_tunnel.inc();
                return;
            }
            Err(ServerError::Unauthorized) => {
                metrics.dropped_packets.to_endhost_unauthorized.inc();
                return;
            }
            Err(e) => {
                metrics.dropped_datagrams.to_endhost_internal_error.inc();
                tracing::debug!(err=%e, ?target, "could not encrypt outbound packet");
                return;
            }
        };

        if let Some(packet_meta) = packet_meta {
            metrics.to_endhost.count(packet_meta.packet_len);
            observer.observe_packet(now, session_data.as_ref(), packet_meta);
        }
    }

    fn observed_packet_meta(
        packet: &ScionPacketView,
        direction: ObservedPacketDirection,
    ) -> ObservedPacketMeta {
        let header = packet.header();

        ObservedPacketMeta {
            src_ia: header.src_ia(),
            dst_ia: header.dst_ia(),
            packet_len: header.header_len() as usize + packet.payload().len(),
            direction,
        }
    }

    fn outbound_packet_meta(packet: &[u8]) -> Option<ObservedPacketMeta> {
        // Outbound queue entries are copied from packets that already passed
        // dispatcher classification, so the egress accounting path only needs a
        // zero-copy SCION header parse to recover src/dst IA and packet length
        // before WireGuard encrypts the buffer in place.
        let (view, _) = ScionPacketView::try_from_slice(packet).ok()?;

        Some(Self::observed_packet_meta(
            view,
            ObservedPacketDirection::Egress,
        ))
    }

    /// Runs the server until `cancel` is cancelled.
    ///
    /// # Errors
    ///
    /// Returns an error if the server cannot create its rate limiter.
    pub async fn start_server(mut self, cancel: CancellationToken) -> Result<(), BuildError> {
        let mut snaptun_srv = SnapTunServer::new(
            self.static_server_secret,
            HANDSHAKE_LIMIT,
            self.authz,
            self.pool.clone(),
            PendingBudget::new(MAX_PENDING_BYTES),
            Instant::now(),
        )?;
        let mut timer = interval(Duration::from_millis(250));
        let socket = self.socket;
        let metrics = self.metrics;
        let local_addr = ScionHostAddr::from(
            socket
                .local_addr()
                .map(|s| s.ip())
                .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        );
        let server_task = async move {
            let mut receiver: UdpBatchReceiver<BATCH_SIZE> = match UdpBatchReceiver::new(&socket) {
                Ok(receiver) => receiver,
                Err(err) => {
                    tracing::error!(err=?err, "could not initialize batched UDP receiver");
                    return;
                }
            };
            let mut sender =
                match UdpBatchSender::<PacketBuf, BATCH_SIZE, PACKET_BUF_SIZE>::new(&socket) {
                    Ok(sender) => sender,
                    Err(err) => {
                        tracing::error!(err=?err, "could not initialize batched UDP sender");
                        return;
                    }
                };
            loop {
                tokio::select! {
                    recv_res = receiver.recv_batch(&socket, |in_pkt, from| {
                        let now = Instant::now();
                        match snaptun_srv.handle_incoming(now, from, in_pkt) {
                            Ok(IncomingAction::Reply { len }) => {
                                match self.pool.get_copy(&in_pkt[..len]) {
                                    Ok(reply) => Self::try_queue_batched_packet(
                                        &socket, &mut sender, PacketBuf::new(reply), from, &metrics,
                                    ),
                                    Err(_) => metrics.dropped_datagrams.to_endhost_too_large.inc(),
                                }
                            }
                            Ok(IncomingAction::Forward { session_data, packet }) => {
                                match inbound_datagram_check(&in_pkt[packet], from.ip()) {
                                    Ok(view) => {
                                        self.observer.observe_packet(
                                            now,
                                            session_data.as_ref(),
                                            Self::observed_packet_meta(
                                                view,
                                                ObservedPacketDirection::Ingress,
                                            ),
                                        );
                                        self.dispatcher.try_dispatch(view);
                                    }
                                    Err(e) => {
                                        tracing::debug!(err=%e, "Inbound datagram check failed");
                                        Self::count_policy_drop(&metrics, &e);
                                        // Use the first assigned address for the SCMP reply.
                                        let mut target_buf = PacketBuf::new(self.pool.get());
                                        target_buf
                                            .keep(HEADROOM, MAX_PACKET_LEN)
                                            .expect("a pool buffer is larger than the headroom and the tailroom");
                                        match Self::create_scmp_error(
                                            e,
                                            local_addr,
                                            // XXX: the SNAP generating SCMP errors is a bit bogus,
                                            // as the SNAP technically is not a node in the
                                            // SCION-network.
                                            ScionAddr::new(IsdAsn::WILDCARD, from.ip().into()),
                                            &mut target_buf,
                                        ) {
                                            Ok(n) => {
                                                target_buf
                                                    .keep(0, n)
                                                    .expect("the SCMP error fits into the packet");
                                                match snaptun_srv.handle_outgoing(now, from, target_buf) {
                                                    Ok(_) => metrics.to_endhost.count(n),
                                                    Err(ServerError::QueueFull) => {
                                                        metrics.dropped_packets.to_endhost_tunnel_queue_full.inc();
                                                    }
                                                    Err(e) => {
                                                        tracing::debug!(err=%e, "could not encrypt SCMP error packet");
                                                    }
                                                }
                                            },
                                            Err(e) => {
                                                tracing::error!(err=?e, "Failed to create SCMP error packet");
                                            }
                                        }
                                    }
                                }
                            }
                            Ok(IncomingAction::Nothing) => {}
                            Ok(_) => {
                                metrics.dropped_datagrams.to_scion_router_internal_error.inc();
                                tracing::error!("unknown result from incoming packet handling; dropping packet");
                            }
                            Err(ServerError::Unauthorized) => {
                                metrics.dropped_datagrams.to_scion_router_unauthorized.inc();
                            }
                            Err(ServerError::RateLimited) => {
                                metrics.dropped_datagrams.to_scion_router_rate_limited.inc();
                            }
                            Err(ServerError::Internal) => {
                                metrics.dropped_datagrams.to_scion_router_internal_error.inc();
                            }
                            Err(e) => {
                                metrics.dropped_datagrams.to_scion_router_wireguard_error.inc();
                                tracing::error!(err=%e, "wireguard error on incoming packet");
                            }
                        }
                        Self::queue_transmit(&socket, &mut sender, &mut snaptun_srv, &metrics);
                        Ok::<(), std::convert::Infallible>(())
                    }) => {
                        match recv_res {
                            Ok(()) => Self::try_flush_batch_log_err(&socket, &mut sender, &metrics),
                            Err(RecvBatchError::Io(e)) => {
                                tracing::error!(err=?e, "i/o error on batched udp recv");
                            }
                            Err(_) => tracing::error!("unknown error on batched udp recv"),
                        }
                    }
                    outbound = self.outbound_queue.recv() => {
                        let Some((target, packet)) = outbound else {
                            tracing::info!("outbound channel closed");
                            break;
                        };
                        let now = Instant::now();

                        Self::handle_outgoing_packet(
                            self.observer.as_ref(),
                            &metrics,
                            &mut snaptun_srv,
                            now,
                            packet,
                            target,
                        );
                        Self::queue_transmit(&socket, &mut sender, &mut snaptun_srv, &metrics);
                        while !sender.is_full() {
                            let Ok((target, packet)) = self.outbound_queue.try_recv() else {
                                break;
                            };
                            Self::handle_outgoing_packet(
                                self.observer.as_ref(),
                                &metrics,
                                &mut snaptun_srv,
                                now,
                                packet,
                                target,
                            );
                            Self::queue_transmit(&socket, &mut sender, &mut snaptun_srv, &metrics);
                        }
                        Self::try_flush_batch_log_err(&socket, &mut sender, &metrics);
                    }
                    _ = timer.tick() => {
                        // Update timers inside SnapTun server.
                        snaptun_srv.update_timers(Instant::now());
                        Self::queue_transmit(&socket, &mut sender, &mut snaptun_srv, &metrics);
                        metrics.tunnels.set(
                            i64::try_from(snaptun_srv.active_tunnel_count()).unwrap_or(i64::MAX),
                        );
                        Self::report_dispatch_queue_size(
                            &metrics.dispatch_queue_size,
                            &self.outbound_queue,
                        );
                        // Retry datagrams that stayed queued because the socket was not
                        // writable, so a stalled queue does not wait for the next packet.
                        Self::try_flush_batch_log_err(&socket, &mut sender, &metrics);
                    }
                }
            }
        };

        cancel.run_until_cancelled_owned(server_task).await;
        Ok(())
    }

    /// Queues each message of [`SnapTunServer::poll_transmit`] for the network.
    fn queue_transmit(
        socket: &UdpSocket,
        sender: &mut UdpBatchSender<PacketBuf, BATCH_SIZE, PACKET_BUF_SIZE>,
        snaptun_srv: &mut SnapTunServer<A>,
        metrics: &TunnelGatewayMetrics,
    ) {
        while let Some((to, message)) = snaptun_srv.poll_transmit() {
            Self::try_queue_batched_packet(socket, sender, message, to, metrics);
        }
    }

    fn try_flush_batch_log_err(
        socket: &UdpSocket,
        sender: &mut UdpBatchSender<PacketBuf, BATCH_SIZE, PACKET_BUF_SIZE>,
        metrics: &TunnelGatewayMetrics,
    ) {
        let result = sender.try_flush_best_effort(socket);
        // The sender only logs a sample of the datagrams it had to discard, so account for
        // all of them here, including those discarded before the flush hit back pressure.
        metrics
            .dropped_datagrams
            .to_endhost_socket_refused
            .inc_by(sender.take_discarded_datagrams());

        // The queue is retained and flushed again on the next loop iteration or on the next
        // timer tick.
        if let Err(e) = result {
            tracing::debug!(err=%e, "could not flush all batched udp datagrams");
        }
    }

    fn try_queue_batched_packet(
        socket: &UdpSocket,
        sender: &mut UdpBatchSender<PacketBuf, BATCH_SIZE, PACKET_BUF_SIZE>,
        packet: PacketBuf,
        target: SocketAddr,
        metrics: &TunnelGatewayMetrics,
    ) {
        if let Err(error) = sender.try_queue_packet(packet, target) {
            match error {
                QueuePacketError::Full { packet, target } => {
                    Self::try_flush_batch_log_err(socket, sender, metrics);
                    if sender.try_queue_packet(packet, target).is_err() {
                        metrics.dropped_datagrams.to_endhost_sender_full.inc();
                        tracing::debug!(
                            ?target,
                            "dropping outbound packet because batched sender remains full"
                        );
                    }
                }
                QueuePacketError::PacketTooLarge {
                    packet_len,
                    max_packet_size,
                    ..
                } => {
                    metrics.dropped_datagrams.to_endhost_too_large.inc();
                    tracing::debug!(
                        packet_len,
                        max_packet_size,
                        "dropping outbound packet because it exceeds the batched sender max"
                    );
                }
                error => {
                    metrics.dropped_datagrams.to_endhost_internal_error.inc();
                    tracing::debug!(?error, "dropping outbound packet");
                }
            }
        }
    }

    fn count_policy_drop(metrics: &TunnelGatewayMetrics, err: &PacketPolicyError) {
        let dropped = &metrics.dropped_packets;
        let counter = match err {
            PacketPolicyError::MalformedPacket(..) => &dropped.to_scion_router_malformed,
            PacketPolicyError::InvalidSourceAddress(_) => {
                &dropped.to_scion_router_invalid_source_address
            }
            PacketPolicyError::InvalidPathType(..) => &dropped.to_scion_router_invalid_path_type,
        };
        counter.inc();
    }

    fn report_dispatch_queue_size(gauge: &IntGauge, queue: &Receiver<(SocketAddr, PacketBuf)>) {
        gauge.set(i64::try_from(queue.len()).unwrap_or(i64::MAX));
    }

    fn create_scmp_error(
        err: PacketPolicyError,
        local_addr: ScionHostAddr,
        dst_addr: ScionAddr,
        target_buf: &mut [u8],
    ) -> Result<usize, EncodeError> {
        let scmp_message = create_inbound_scmp_error(err);
        let scmp_packet_model = ScionScmpPacket::new(
            ScionAddr::new(dst_addr.isd_asn(), local_addr),
            dst_addr,
            DpPath::Empty,
            scmp_message,
        );
        scmp_packet_model.try_encode(target_buf)
    }
}

fn create_inbound_scmp_error(err: PacketPolicyError) -> scmp::model::ScmpMessage {
    match err {
        PacketPolicyError::MalformedPacket(offending_packet, _) => {
            scmp::model::ScmpParameterProblem::new(
                ScmpParameterProblemCode::InvalidCommonHeader,
                0,
                offending_packet.to_vec(),
            )
            .into()
        }
        PacketPolicyError::InvalidSourceAddress(offending_packet_view) => {
            scmp::model::ScmpParameterProblem::new(
                ScmpParameterProblemCode::InvalidSourceAddress,
                offending_packet_view
                    .header()
                    .src_host_addr_range()
                    .containing_byte_range()
                    .start as u16,
                offending_packet_view.as_slice().to_vec(),
            )
            .into()
        }
        PacketPolicyError::InvalidPathType(offending_packet_view, _type) => {
            scmp::model::ScmpParameterProblem::new(
                ScmpParameterProblemCode::UnknownPathType,
                offending_packet_view
                    .header()
                    .path_type_range()
                    .containing_byte_range()
                    .start as u16,
                offending_packet_view.as_slice().to_vec(),
            )
            .into()
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::SocketAddr,
        sync::{Arc, Mutex},
        time::Instant,
    };

    use ana_gotatun::{
        noise::{Tunn, TunnResult, rate_limiter::RateLimiter},
        packet::{Packet, WgKind},
    };
    use scion_sdk_observability::metrics::registry::MetricsRegistry;
    use sciparse::{
        address::{addr::ScionAddr, host_addr::ScionHostAddr, socket_addr::ScionSocketAddr},
        core::{convert::TryFromView, encode::WireEncode},
        identifier::isd_asn::IsdAsn as ProtoIsdAsn,
        packet::model::{ScionRawPacket, ScionUdpPacket},
        payload::ProtocolNumber,
    };
    use snap_tun::server::{MAX_PENDING_PAYLOADS, SnapTunAuthorization, SnapTunServer};
    use wgx_proto::timers::REJECT_AFTER_TIME;
    use x25519_dalek::PublicKey;

    use super::*;
    use crate::{metrics::DataPlaneMetrics, tunnel_gateway::dispatcher::TunnelGatewayDispatcher};

    struct NoopDispatcher;

    impl Dispatcher for NoopDispatcher {
        fn try_dispatch(&self, _packet: &ScionPacketView) {}
    }

    type TestTunnelGateway = TunnelGateway<TestAuthz, NoopDispatcher, RecordingObserver>;

    struct TestAuthz;

    impl SnapTunAuthorization for TestAuthz {
        type SessionData = ();

        fn is_authorized(
            &self,
            _now: Instant,
            _identity: &[u8; 32],
        ) -> Option<Arc<Self::SessionData>> {
            Some(Arc::new(()))
        }
    }

    #[derive(Default)]
    struct RecordingObserver {
        observed: Mutex<Vec<ObservedPacketMeta>>,
    }

    impl TunnelGatewayObserver<()> for RecordingObserver {
        fn observe_packet(&self, _now: Instant, _session_data: &(), packet: ObservedPacketMeta) {
            self.observed.lock().unwrap().push(packet);
        }
    }

    const CLIENT_ADDR: &str = "192.168.1.1:1234";
    const SERVER_ADDR: &str = "10.0.0.1:5001";

    fn test_packet_bytes(src_ia: &str, dst_ia: &str) -> Vec<u8> {
        let src_ia: ProtoIsdAsn = src_ia.parse().unwrap();
        let dst_ia: ProtoIsdAsn = dst_ia.parse().unwrap();
        let src = ScionAddr::new(src_ia, ScionHostAddr::V4("127.0.0.1".parse().unwrap()));
        let dst = ScionAddr::new(dst_ia, ScionHostAddr::V4("127.0.0.2".parse().unwrap()));
        let packet = ScionRawPacket::new(
            src,
            dst,
            DpPath::Empty,
            ProtocolNumber::Udp,
            b"payload".to_vec(),
        );
        let mut raw = vec![0; packet.required_size()];
        packet
            .try_encode(&mut raw)
            .expect("failed to encode SCION packet");
        raw
    }

    fn pool() -> BufferPool {
        BufferPool::new(PACKET_BUF_SIZE, 16)
    }

    fn test_metrics() -> TunnelGatewayMetrics {
        let registry = MetricsRegistry::new();
        TunnelGatewayMetrics::new(&registry, &DataPlaneMetrics::new(&registry))
    }

    /// Returns a client that uses `ana-gotatun`.
    fn client_tunn(server_public: PublicKey, server_addr: SocketAddr) -> Tunn {
        let rate_limiter = Arc::new(RateLimiter::new(&server_public, 100));
        Tunn::new(
            StaticSecret::from([0u8; 32]),
            server_public,
            None,
            None,
            0,
            rate_limiter,
            server_addr,
        )
    }

    /// A server, its pool, and a client that uses `ana-gotatun`, with a handshake
    /// in progress: the server answered the initiation, and the client did not get
    /// the answer yet.
    struct Setup {
        server: SnapTunServer<TestAuthz>,
        pool: BufferPool,
        client: Tunn,
        /// The handshake response of the server.
        response: Vec<u8>,
    }

    impl Setup {
        fn new() -> Self {
            let static_server = StaticSecret::from([2u8; 32]);
            let server_public = PublicKey::from(&static_server);
            let pool = pool();
            let mut server = SnapTunServer::new(
                static_server,
                100,
                Arc::new(TestAuthz),
                pool.clone(),
                PendingBudget::new(MAX_PENDING_BYTES),
                Instant::now(),
            )
            .expect("the handshake limit is valid");
            let mut client = client_tunn(server_public, SERVER_ADDR.parse().unwrap());

            let bootstrap_raw = test_packet_bytes("1-ff00:0:110", "1-ff00:0:111");
            let Some(WgKind::HandshakeInit(init)) =
                client.handle_outgoing_packet(Packet::copy_from(bootstrap_raw.as_slice()))
            else {
                panic!("expected handshake init")
            };
            let mut buf = init.into_bytes().to_vec();
            let action = server.handle_incoming(Instant::now(), client_addr(), &mut buf);
            let Ok(IncomingAction::Reply { len }) = action else {
                panic!("expected a handshake response, got {action:?}");
            };
            buf.truncate(len);
            Self {
                server,
                pool,
                client,
                response: buf,
            }
        }

        /// Gives the handshake response to the client, and the messages of the
        /// client to the server.
        fn complete_handshake(&mut self) {
            let response = Packet::copy_from(self.response.as_slice())
                .try_into_wg()
                .unwrap();
            let mut client_to_server = Vec::new();
            match self.client.handle_incoming_packet(response) {
                TunnResult::Done => {}
                TunnResult::WriteToNetwork(packet) => client_to_server.push(wire_bytes(packet)),
                result => panic!("unexpected client handshake result: {result:?}"),
            }
            client_to_server.extend(self.client.get_queued_packets().map(wire_bytes));
            assert!(!client_to_server.is_empty());

            for message in client_to_server {
                let mut buf = message;
                let result = self
                    .server
                    .handle_incoming(Instant::now(), client_addr(), &mut buf);
                assert!(matches!(
                    result,
                    Ok(IncomingAction::Forward { .. } | IncomingAction::Nothing)
                ));
            }
        }

        /// Lets the session of the tunnel expire. Returns the time after the expiry.
        fn expire_session(&mut self) -> Instant {
            let now = Instant::now() + REJECT_AFTER_TIME + Duration::from_secs(1);
            self.server.update_timers(now);
            now
        }

        /// Gives the one handshake initiation of the server to the client, the response of the
        /// client to the server, and the keepalive of the server to the client.
        fn answer_initiation(&mut self, now: Instant) {
            let (to, init) = self
                .server
                .poll_transmit()
                .expect("the server starts a handshake");
            assert_eq!(to, client_addr());
            let init = Packet::copy_from(&init[..]).try_into_wg().unwrap();
            let TunnResult::WriteToNetwork(response) = self.client.handle_incoming_packet(init)
            else {
                panic!("expected a handshake response from the client")
            };

            let mut buf = wire_bytes(response);
            let action = self.server.handle_incoming(now, client_addr(), &mut buf);
            let Ok(IncomingAction::Reply { len }) = action else {
                panic!("expected a keepalive, got {action:?}");
            };
            let keepalive = Packet::copy_from(&buf[..len]).try_into_wg().unwrap();
            let _ = self.client.handle_incoming_packet(keepalive);
        }

        fn decrypt_at_client(&mut self, message: &[u8]) -> Vec<u8> {
            let wg = Packet::copy_from(message).try_into_wg().unwrap();
            let TunnResult::WriteToTunnel(plaintext) = self.client.handle_incoming_packet(wg)
            else {
                panic!("expected packet to be delivered to the client")
            };
            plaintext.to_vec()
        }
    }

    fn client_addr() -> SocketAddr {
        CLIENT_ADDR.parse().unwrap()
    }

    fn wire_bytes(message: WgKind) -> Vec<u8> {
        match message {
            WgKind::HandshakeInit(p) => p.into_bytes().to_vec(),
            WgKind::HandshakeResp(p) => p.into_bytes().to_vec(),
            WgKind::CookieReply(p) => p.into_bytes().to_vec(),
            WgKind::Data(p) => p.into_bytes().to_vec(),
        }
    }

    fn egress_meta(raw: &[u8]) -> ObservedPacketMeta {
        ObservedPacketMeta {
            src_ia: "1-ff00:0:111".parse().unwrap(),
            dst_ia: "1-ff00:0:110".parse().unwrap(),
            packet_len: raw.len(),
            direction: ObservedPacketDirection::Egress,
        }
    }

    #[test]
    fn outbound_packet_meta_extracts_src_and_dst_ia() {
        let raw = test_packet_bytes("1-ff00:0:110", "1-ff00:0:111");

        let metadata =
            TestTunnelGateway::outbound_packet_meta(&raw).expect("expected packet metadata");

        assert_eq!(metadata.src_ia, "1-ff00:0:110".parse().unwrap());
        assert_eq!(metadata.dst_ia, "1-ff00:0:111".parse().unwrap());
        assert_eq!(metadata.packet_len, raw.len());
        assert_eq!(metadata.direction, ObservedPacketDirection::Egress);
    }

    #[test]
    fn outbound_packet_meta_returns_none_for_malformed_packet() {
        assert!(TestTunnelGateway::outbound_packet_meta(b"not a scion packet").is_none());
    }

    #[test]
    fn handle_outgoing_packet_observes_successful_encapsulation() {
        let observer = RecordingObserver::default();
        let metrics = test_metrics();
        let mut setup = Setup::new();
        setup.complete_handshake();

        let outbound_raw = test_packet_bytes("1-ff00:0:111", "1-ff00:0:110");
        let packet =
            PacketBuf::copy_with_room(&setup.pool, HEADROOM, &outbound_raw, TAILROOM).unwrap();
        TestTunnelGateway::handle_outgoing_packet(
            &observer,
            &metrics,
            &mut setup.server,
            Instant::now(),
            packet,
            client_addr(),
        );
        let (to, message) = setup
            .server
            .poll_transmit()
            .expect("the server gives out the data message");

        assert_eq!(to, client_addr());
        assert_eq!(setup.decrypt_at_client(&message), outbound_raw);
        assert_eq!(
            observer.observed.lock().unwrap().as_slice(),
            &[egress_meta(&outbound_raw)]
        );
        assert_eq!(metrics.to_endhost.packets.get(), 1);
        assert_eq!(metrics.to_endhost.bytes.get(), outbound_raw.len() as u64);
        assert_eq!(metrics.dropped_packets.to_endhost_no_tunnel.get(), 0);
    }

    #[test]
    fn handle_outgoing_packet_skips_observation_without_active_tunnel() {
        let observer = RecordingObserver::default();
        let metrics = test_metrics();
        let pool = pool();
        let mut server = SnapTunServer::new(
            StaticSecret::from([2u8; 32]),
            100,
            Arc::new(TestAuthz),
            pool.clone(),
            PendingBudget::new(MAX_PENDING_BYTES),
            Instant::now(),
        )
        .expect("the handshake limit is valid");
        let raw = test_packet_bytes("1-ff00:0:111", "1-ff00:0:110");
        let packet = PacketBuf::copy_with_room(&pool, HEADROOM, &raw, TAILROOM).unwrap();

        TestTunnelGateway::handle_outgoing_packet(
            &observer,
            &metrics,
            &mut server,
            Instant::now(),
            packet,
            client_addr(),
        );
        assert!(server.poll_transmit().is_none());
        assert!(observer.observed.lock().unwrap().is_empty());
        assert_eq!(metrics.to_endhost.packets.get(), 0);
        assert_eq!(metrics.dropped_packets.to_endhost_no_tunnel.get(), 1);
    }

    /// After the session expired, a payload for the tunnel is observed when the gateway hands it
    /// over, and it goes out when a new session stands.
    #[test]
    fn handle_outgoing_packet_observes_payload_before_queued_delivery() {
        let observer = RecordingObserver::default();
        let metrics = test_metrics();
        let mut setup = Setup::new();
        setup.complete_handshake();
        let now = setup.expire_session();

        let outbound_raw = test_packet_bytes("1-ff00:0:111", "1-ff00:0:110");
        let packet =
            PacketBuf::copy_with_room(&setup.pool, HEADROOM, &outbound_raw, TAILROOM).unwrap();
        TestTunnelGateway::handle_outgoing_packet(
            &observer,
            &metrics,
            &mut setup.server,
            now,
            packet,
            client_addr(),
        );
        assert_eq!(
            observer.observed.lock().unwrap().as_slice(),
            &[egress_meta(&outbound_raw)]
        );

        setup.answer_initiation(now);

        let (to, kept) = setup
            .server
            .poll_transmit()
            .expect("expected the kept payload to go out with the session");
        assert_eq!(to, client_addr());
        assert_eq!(setup.decrypt_at_client(&kept), outbound_raw);
        assert_eq!(
            observer.observed.lock().unwrap().len(),
            1,
            "the delivery of a kept payload is not observed again"
        );
        assert_eq!(metrics.to_endhost.packets.get(), 1);
    }

    /// A tunnel that waits for a handshake keeps a limited number of packets. The gateway counts
    /// a packet that the tunnel drops because its queue is full.
    #[test]
    fn handle_outgoing_packet_counts_a_packet_that_the_tunnel_queue_drops() {
        let observer = RecordingObserver::default();
        let metrics = test_metrics();
        let mut setup = Setup::new();
        setup.complete_handshake();
        let now = setup.expire_session();
        let outbound_raw = test_packet_bytes("1-ff00:0:111", "1-ff00:0:110");

        for _ in 0..MAX_PENDING_PAYLOADS {
            let packet =
                PacketBuf::copy_with_room(&setup.pool, HEADROOM, &outbound_raw, TAILROOM).unwrap();
            TestTunnelGateway::handle_outgoing_packet(
                &observer,
                &metrics,
                &mut setup.server,
                now,
                packet,
                client_addr(),
            );
        }
        let (_, init) = setup
            .server
            .poll_transmit()
            .expect("the server starts a handshake");
        assert_eq!(init.len(), 148, "expected a handshake initiation");
        assert!(setup.server.poll_transmit().is_none());

        let packet =
            PacketBuf::copy_with_room(&setup.pool, HEADROOM, &outbound_raw, TAILROOM).unwrap();
        TestTunnelGateway::handle_outgoing_packet(
            &observer,
            &metrics,
            &mut setup.server,
            now,
            packet,
            client_addr(),
        );
        assert!(setup.server.poll_transmit().is_none());

        assert_eq!(
            metrics.to_endhost.packets.get(),
            MAX_PENDING_PAYLOADS as u64
        );
        assert_eq!(
            metrics.dropped_packets.to_endhost_tunnel_queue_full.get(),
            1
        );
        assert_eq!(
            observer.observed.lock().unwrap().len(),
            MAX_PENDING_PAYLOADS
        );
    }

    /// Before the client confirms a session, the tunnel keeps no packet. The gateway counts the
    /// dropped packet and does not observe it.
    #[test]
    fn handle_outgoing_packet_counts_a_packet_for_an_unconfirmed_tunnel() {
        let observer = RecordingObserver::default();
        let metrics = test_metrics();
        let mut setup = Setup::new();
        let outbound_raw = test_packet_bytes("1-ff00:0:111", "1-ff00:0:110");
        let packet =
            PacketBuf::copy_with_room(&setup.pool, HEADROOM, &outbound_raw, TAILROOM).unwrap();

        TestTunnelGateway::handle_outgoing_packet(
            &observer,
            &metrics,
            &mut setup.server,
            Instant::now(),
            packet,
            client_addr(),
        );
        assert!(setup.server.poll_transmit().is_none());
        assert!(observer.observed.lock().unwrap().is_empty());
        assert_eq!(metrics.to_endhost.packets.get(), 0);
        assert_eq!(
            metrics.dropped_packets.to_endhost_tunnel_unconfirmed.get(),
            1
        );
    }

    /// A tunnel gateway that runs on a local socket until the test cancels it.
    struct RunningGateway {
        addr: SocketAddr,
        static_public: PublicKey,
        metrics: TunnelGatewayMetrics,
        dispatcher: TunnelGatewayDispatcher,
        cancel: CancellationToken,
    }

    impl RunningGateway {
        async fn start() -> Self {
            let metrics = test_metrics();
            let (dispatcher, dispatcher_rx) = TunnelGatewayDispatcher::new(metrics.dispatcher());
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = socket.local_addr().unwrap();
            let static_secret = StaticSecret::from([2u8; 32]);
            let static_public = PublicKey::from(&static_secret);
            let gateway: TestTunnelGateway = TunnelGateway::new(
                socket,
                static_secret,
                Arc::new(TestAuthz),
                Arc::new(NoopDispatcher),
                Arc::new(RecordingObserver::default()),
                dispatcher_rx,
                metrics.clone(),
            );
            let cancel = CancellationToken::new();
            tokio::spawn(gateway.start_server(cancel.clone()));
            Self {
                addr,
                static_public,
                metrics,
                dispatcher,
                cancel,
            }
        }
    }

    impl Drop for RunningGateway {
        fn drop(&mut self) {
            self.cancel.cancel();
        }
    }

    /// Waits until `done` returns true. Panics after five seconds.
    async fn wait_until(what: &str, done: impl Fn() -> bool) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while !done() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out: {what}"));
    }

    #[tokio::test]
    async fn gateway_counts_the_tunnel_of_an_endhost() {
        let gateway = RunningGateway::start().await;
        let client_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut client = client_tunn(gateway.static_public, gateway.addr);
        let raw = test_packet_bytes("1-ff00:0:110", "1-ff00:0:111");

        let Some(WgKind::HandshakeInit(hs_init)) =
            client.handle_outgoing_packet(Packet::copy_from(raw.as_slice()))
        else {
            panic!("expected handshake init")
        };
        client_socket
            .send_to(&hs_init.into_bytes(), gateway.addr)
            .await
            .unwrap();
        let mut buf = vec![0u8; PACKET_BUF_SIZE];
        let (len, _) = client_socket.recv_from(&mut buf).await.unwrap();
        let hs_resp = Packet::copy_from(&buf[..len]).try_into_wg().unwrap();
        assert!(matches!(hs_resp, WgKind::HandshakeResp(_)));

        wait_until("the gateway reports the tunnel", || {
            gateway.metrics.tunnels.get() == 1
        })
        .await;
    }

    #[tokio::test]
    async fn gateway_answers_a_packet_with_a_wrong_source_address_with_an_scmp_error() {
        let gateway = RunningGateway::start().await;
        let client_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut client = client_tunn(gateway.static_public, gateway.addr);
        // The client sends from 127.0.0.1, so the source address 127.0.0.3 is wrong.
        let ia: ProtoIsdAsn = "1-ff00:0:110".parse().unwrap();
        let packet = ScionRawPacket::new(
            ScionAddr::new(ia, ScionHostAddr::V4("127.0.0.3".parse().unwrap())),
            ScionAddr::new(ia, ScionHostAddr::V4("127.0.0.2".parse().unwrap())),
            DpPath::Empty,
            ProtocolNumber::Udp,
            b"payload".to_vec(),
        );
        let mut raw = vec![0; packet.required_size()];
        packet.try_encode(&mut raw).unwrap();

        let Some(WgKind::HandshakeInit(hs_init)) =
            client.handle_outgoing_packet(Packet::copy_from(raw.as_slice()))
        else {
            panic!("expected handshake init")
        };
        client_socket
            .send_to(&hs_init.into_bytes(), gateway.addr)
            .await
            .unwrap();
        let mut buf = vec![0u8; PACKET_BUF_SIZE];
        let (len, _) = client_socket.recv_from(&mut buf).await.unwrap();
        let hs_resp = Packet::copy_from(&buf[..len]).try_into_wg().unwrap();
        let mut to_gateway: Vec<WgKind> = Vec::new();
        if let TunnResult::WriteToNetwork(packet) = client.handle_incoming_packet(hs_resp) {
            to_gateway.push(packet);
        }
        to_gateway.extend(client.get_queued_packets());
        for packet in to_gateway {
            client_socket
                .send_to(&wire_bytes(packet), gateway.addr)
                .await
                .unwrap();
        }

        wait_until("the gateway drops the packet", || {
            gateway
                .metrics
                .dropped_packets
                .to_scion_router_invalid_source_address
                .get()
                == 1
        })
        .await;
        // The gateway counts the drop and the SCMP error without a yield in between.
        assert_eq!(gateway.metrics.to_endhost.packets.get(), 1);

        let reply = loop {
            let (len, _) =
                tokio::time::timeout(Duration::from_secs(2), client_socket.recv_from(&mut buf))
                    .await
                    .expect("timeout waiting for the SCMP error")
                    .unwrap();
            let wg = Packet::copy_from(&buf[..len]).try_into_wg().unwrap();
            if let TunnResult::WriteToTunnel(packet) = client.handle_incoming_packet(wg)
                && !packet.is_empty()
            {
                break packet;
            }
        };
        let (scmp, rest) = ScionScmpPacket::try_from_slice(&reply).unwrap();
        assert!(
            rest.is_empty(),
            "the reply has {} bytes after the SCMP error",
            rest.len()
        );
        let scmp::model::ScmpMessage::ParameterProblem(problem) = scmp.payload else {
            panic!("expected a parameter problem, got {:?}", scmp.payload);
        };
        assert_eq!(problem.code, ScmpParameterProblemCode::InvalidSourceAddress);
        assert_eq!(problem.get_offending_packet(), raw.as_slice());
    }

    /// A SCION/UDP packet that the tunnel gateway dispatcher accepts.
    fn dispatchable_packet_bytes() -> Vec<u8> {
        let ia: ProtoIsdAsn = "1-ff00:0:110".parse().unwrap();
        let packet = ScionUdpPacket::new(
            ScionSocketAddr::new(ia, ScionHostAddr::V4("127.0.0.1".parse().unwrap()), 5000),
            ScionSocketAddr::new(ia, ScionHostAddr::V4("127.0.0.2".parse().unwrap()), 6000),
            DpPath::Empty,
            b"payload".as_ref().into(),
        )
        .into_raw();
        let mut raw = vec![0; packet.required_size()];
        packet.try_encode(&mut raw).unwrap();
        raw
    }

    #[tokio::test]
    async fn gateway_drops_a_packet_to_an_endhost_without_a_tunnel() {
        let gateway = RunningGateway::start().await;
        let raw = dispatchable_packet_bytes();
        let (view, _) = ScionPacketView::try_from_slice(&raw).unwrap();

        gateway.dispatcher.try_dispatch(view);

        wait_until("the gateway drops the packet", || {
            gateway.metrics.dropped_packets.to_endhost_no_tunnel.get() == 1
        })
        .await;
        assert_eq!(gateway.metrics.to_endhost.packets.get(), 0);
    }

    #[test]
    fn dispatch_queue_size_is_the_number_of_queued_packets() {
        let metrics = test_metrics();
        let (dispatcher, mut receiver) = TunnelGatewayDispatcher::new(metrics.dispatcher());
        let raw = dispatchable_packet_bytes();
        let (view, _) = ScionPacketView::try_from_slice(&raw).unwrap();
        dispatcher.try_dispatch(view);
        dispatcher.try_dispatch(view);

        TestTunnelGateway::report_dispatch_queue_size(
            &metrics.dispatch_queue_size,
            &receiver.outbound_queue,
        );
        assert_eq!(metrics.dispatch_queue_size.get(), 2);

        receiver
            .outbound_queue
            .try_recv()
            .expect("a packet in the queue");
        TestTunnelGateway::report_dispatch_queue_size(
            &metrics.dispatch_queue_size,
            &receiver.outbound_queue,
        );
        assert_eq!(metrics.dispatch_queue_size.get(), 1);
    }
}
