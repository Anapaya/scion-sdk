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

//! Integration tests for a QUIC handshake in which the ClientHello spans more
//! than one Initial datagram.
//!
//! A ClientHello with a post-quantum key share, such as X25519MLKEM768, is too
//! large for one Initial datagram. The client in these tests adds padding
//! protocols to its ALPN list. Thus its ClientHello has approximately the same
//! size as a post-quantum ClientHello, with each TLS library version.

mod common;

use std::{
    convert::Infallible,
    net::Ipv4Addr,
    pin::Pin,
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
};

use bytes::Bytes;
use http_body::{Body, Frame};
use scion_quic::{
    h3::{
        client::Http3Client,
        server::{H3RequestBody, Http3Server, Http3ServerConfig, HttpService},
    },
    quic::{
        config::QuicConfig,
        connection::ConnectionHandle,
        server_endpoint::{QuicScionEndpointDriver, QuicScionServerEndpoint},
    },
    socket::{BoxedSocketError, GenericScionUdpSocket},
};
use sciparse::address::ip_socket_addr::ScionSocketIpAddr;
use tokio_util::sync::CancellationToken;

use crate::common::{MockScionSocket, generate_server_config, test_metrics};

/// The number of padding protocols in the ALPN list of the client.
const PADDING_PROTOCOLS: usize = 10;
/// The length of one padding protocol. Together, the padding protocols are a
/// little larger than an ML-KEM-768 key share (1184 bytes).
const PADDING_PROTOCOL_LEN: usize = 120;

fn client_addr() -> ScionSocketIpAddr {
    ScionSocketIpAddr::new(
        "1-ff00:0:0".parse().unwrap(),
        Ipv4Addr::new(10, 1, 1, 1).into(),
        40001,
    )
}

fn server_addr() -> ScionSocketIpAddr {
    ScionSocketIpAddr::new(
        "2-ff00:0:0".parse().unwrap(),
        Ipv4Addr::new(10, 2, 1, 1).into(),
        40002,
    )
}

/// Returns the ALPN list of the client: `h3`, followed by the padding protocols.
fn padded_alpn() -> Vec<Vec<u8>> {
    let mut protos = vec![b"h3".to_vec()];
    for i in 0..PADDING_PROTOCOLS {
        let mut proto = format!("padding-{i:02}-").into_bytes();
        proto.resize(PADDING_PROTOCOL_LEN, b'x');
        protos.push(proto);
    }
    protos
}

/// A response or request body with at most one data frame.
struct OnceBody(Option<Bytes>);

impl Body for OnceBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        Poll::Ready(self.0.take().map(|b| Ok(Frame::data(b))))
    }
}

/// Answers every request with `200 OK`.
#[derive(Clone)]
struct OkService;

impl HttpService for OkService {
    type Body = H3RequestBody;
    type ResponseBody = OnceBody;

    async fn call(&self, _req: http::Request<H3RequestBody>) -> http::Response<OnceBody> {
        http::Response::builder()
            .status(http::StatusCode::OK)
            .body(OnceBody(Some(Bytes::from_static(b"hello"))))
            .unwrap()
    }
}

/// Starts the server endpoint on `socket`. Cancel the returned token to stop it.
fn spawn_server(socket: MockScionSocket) -> CancellationToken {
    let socket: Arc<dyn GenericScionUdpSocket> = Arc::new(socket);
    let (config, cert, key) = generate_server_config();
    let endpoint =
        QuicScionServerEndpoint::new([5u8; 32], config, socket.local_addr(), test_metrics());
    let driver = QuicScionEndpointDriver::with_config(
        endpoint,
        socket,
        |_handle: ConnectionHandle<Http3Server<OkService>>| {},
        Http3ServerConfig::new(OkService),
    );

    let cancel = CancellationToken::new();
    let cancel_task = cancel.clone();
    tokio::spawn(async move {
        // Keep the certificate and key files until the server stops.
        let _keep_alive = (cert, key);
        let _ = driver.run(cancel_task).await;
    });
    cancel
}

/// What [`InitialShaper`] does with the Initial datagrams that the client sends
/// after the Retry.
#[derive(Clone, Copy, Debug)]
enum Shaping {
    /// Send the datagrams in their order.
    InOrder,
    /// Send the second datagram before the first datagram.
    Reorder,
    /// Drop the first datagram. The client must send the data again.
    DropFirst,
}

/// A client socket that counts the Initial datagrams of the client, and
/// changes the order of the datagrams after the Retry or drops one of them.
struct InitialShaper {
    inner: MockScionSocket,
    shaping: Shaping,
    /// The Initial datagrams without a token, which the client sends before the
    /// Retry.
    initials_before_retry: AtomicUsize,
    /// The Initial datagrams with the token of the Retry.
    initials_after_retry: AtomicUsize,
    held: StdMutex<Option<(Vec<u8>, ScionSocketIpAddr)>>,
}

impl InitialShaper {
    fn new(inner: MockScionSocket, shaping: Shaping) -> Self {
        Self {
            inner,
            shaping,
            initials_before_retry: AtomicUsize::new(0),
            initials_after_retry: AtomicUsize::new(0),
            held: StdMutex::new(None),
        }
    }
}

#[async_trait::async_trait]
impl GenericScionUdpSocket for InitialShaper {
    async fn send_to(
        &self,
        payload: &[u8],
        destination: ScionSocketIpAddr,
    ) -> Result<(), BoxedSocketError> {
        let mut packet = payload.to_vec();
        let token = match squiche::Header::from_slice(&mut packet, squiche::MAX_CONN_ID_LEN) {
            Ok(hdr) if hdr.ty == squiche::Type::Initial => hdr.token.unwrap_or_default(),
            _ => return self.inner.send_to(payload, destination).await,
        };
        if token.is_empty() {
            self.initials_before_retry.fetch_add(1, Ordering::SeqCst);
            return self.inner.send_to(payload, destination).await;
        }

        let index = self.initials_after_retry.fetch_add(1, Ordering::SeqCst);
        match (self.shaping, index) {
            (Shaping::Reorder, 0) => {
                *self.held.lock().unwrap() = Some((payload.to_vec(), destination));
                Ok(())
            }
            (Shaping::Reorder, 1) => {
                self.inner.send_to(payload, destination).await?;
                let held = self.held.lock().unwrap().take();
                match held {
                    Some((first, to)) => self.inner.send_to(&first, to).await,
                    None => Ok(()),
                }
            }
            (Shaping::DropFirst, 0) => Ok(()),
            _ => self.inner.send_to(payload, destination).await,
        }
    }

    async fn recv_from(
        &self,
        buf: &mut [u8],
    ) -> Result<(usize, ScionSocketIpAddr), BoxedSocketError> {
        self.inner.recv_from(buf).await
    }

    fn local_addr(&self) -> ScionSocketIpAddr {
        self.inner.local_addr()
    }
}

/// Sends one request with the padded ClientHello through a socket that applies
/// `shaping`, and returns the socket to read its counters.
async fn get_through(shaping: Shaping) -> Arc<InitialShaper> {
    let (client_socket, server_socket) = MockScionSocket::pair(8192, client_addr(), server_addr());
    let server = spawn_server(server_socket);
    let shaper = Arc::new(InitialShaper::new(client_socket, shaping));
    let client = Http3Client::with_config(
        server_addr(),
        shaper.clone(),
        Some("localhost".to_string()),
        QuicConfig::builder()
            .verify_peer(false)
            .application_protos(padded_alpn())
            .build(),
    );

    let request = http::Request::builder()
        .method(http::Method::GET)
        .uri("https://example.com/")
        .body(OnceBody(None))
        .unwrap();
    let response = client.request(request).await.expect("request");
    assert_eq!(response.status(), http::StatusCode::OK);

    server.cancel();
    shaper
}

/// Returns the number of Initial datagrams before and after the Retry, and
/// makes sure that the ClientHello spans more than one datagram.
fn initial_counts(shaper: &InitialShaper) -> (usize, usize) {
    let before = shaper.initials_before_retry.load(Ordering::SeqCst);
    let after = shaper.initials_after_retry.load(Ordering::SeqCst);
    assert!(
        before >= 2,
        "the ClientHello must span more than one Initial datagram, got {before}"
    );
    (before, after)
}

#[test_log::test(tokio::test)]
#[ntest::timeout(15_000)]
async fn split_client_hello_in_order() {
    let shaper = get_through(Shaping::InOrder).await;
    let (before, after) = initial_counts(&shaper);
    assert!(after >= before);
}

#[test_log::test(tokio::test)]
#[ntest::timeout(15_000)]
async fn split_client_hello_reordered() {
    let shaper = get_through(Shaping::Reorder).await;
    let (before, after) = initial_counts(&shaper);
    assert!(after >= before);
}

#[test_log::test(tokio::test)]
#[ntest::timeout(15_000)]
async fn split_client_hello_first_datagram_lost() {
    let shaper = get_through(Shaping::DropFirst).await;
    let (before, after) = initial_counts(&shaper);
    assert!(
        after > before,
        "the client must send the dropped data again"
    );
}
