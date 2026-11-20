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

//! Endpoint definitions and endpoint handlers of the WAP control service.
//!
//! Authorization is granted for the address a request arrives on, so the router has to be served
//! with
//! [`into_make_service_with_connect_info`](axum::Router::into_make_service_with_connect_info);
//! without it the [`ConnectInfo`] extractor has nothing to read and every request fails.
//!
//! The sponsor of a grant comes from the SNAP token. So the router needs the auth middleware, which
//! puts the token claims into the request extensions.
//!
//! If the middleware is missing, every `AuthorizeTargets` request fails.

use std::{net::SocketAddr, sync::Arc, time::SystemTime};

use axum::{
    Extension, Router,
    extract::{ConnectInfo, State},
};
use axum_connect_rpc::{
    error::{CrpcError, CrpcErrorCode},
    extractor::ConnectRpcAny,
};
use snap_tokens::AnyClaims;

use crate::{
    pg_wap::crpc::model::{
        AuthorizeTargetsError, ControlServiceAPIHandler, ResolveDomainError, Sponsor,
    },
    proto::anapaya::wap::v1 as rpc,
};

/// The Connect RPC path of the `anapaya.wap.v1.WapControl` service.
pub const SERVICE_PATH: &str = "/anapaya.wap.v1.WapControl";
/// The path of the `AuthorizeTargets` method, relative to [`SERVICE_PATH`].
pub const AUTHORIZE_TARGETS: &str = "/AuthorizeTargets";
/// The path of the `ResolveDomain` method, relative to [`SERVICE_PATH`].
pub const RESOLVE_DOMAIN: &str = "/ResolveDomain";

/// Nests the WAP control plane API routes into the provided `router`.
pub fn nest_crpc_api(router: Router, handler: Arc<dyn ControlServiceAPIHandler>) -> Router {
    router.nest(
        SERVICE_PATH,
        Router::new()
            .route(
                AUTHORIZE_TARGETS,
                axum::routing::post(authorize_targets_handler),
            )
            .route(RESOLVE_DOMAIN, axum::routing::post(resolve_domain_handler))
            .with_state(handler),
    )
}

async fn authorize_targets_handler(
    State(handler): State<Arc<dyn ControlServiceAPIHandler>>,
    ConnectInfo(client): ConnectInfo<SocketAddr>,
    Extension(claims): Extension<AnyClaims>,
    request: ConnectRpcAny<rpc::AuthorizeTargetsRequest>,
) -> Result<ConnectRpcAny<rpc::AuthorizeTargetsResponse>, CrpcError> {
    // One timestamp for the whole request, so everything it grants expires together.
    let now = SystemTime::now();

    let codec = request.codec();

    let request = request.into_inner().try_into_model().map_err(|err| {
        tracing::debug!(%client, "Rejecting an authorization request: {err}");
        CrpcError::new(CrpcErrorCode::InvalidArgument, err.to_string())
    })?;

    let sponsor = Sponsor::from_claims(&claims).map_err(|err| {
        tracing::debug!(%client, "Rejecting an authorization request: {err}");
        CrpcError::new(CrpcErrorCode::PermissionDenied, err.to_string())
    })?;

    let response = handler
        .authorize_targets(client.ip(), sponsor, request, now)
        .map_err(|e| {
            tracing::info!(%client, ?e, "Authorization request failed");

            let (code, msg) = match e {
                AuthorizeTargetsError::InvalidRequest(msg) => (CrpcErrorCode::InvalidArgument, msg),
                AuthorizeTargetsError::LimitReached(msg)
                | AuthorizeTargetsError::NotSponsored(msg) => {
                    (CrpcErrorCode::PermissionDenied, msg)
                }
                AuthorizeTargetsError::Internal(_) => {
                    (CrpcErrorCode::Internal, "internal error".to_owned())
                }
            };

            CrpcError::new(code, msg)
        })?;

    Ok(ConnectRpcAny::from_parts(response.into(), codec))
}

async fn resolve_domain_handler(
    State(handler): State<Arc<dyn ControlServiceAPIHandler>>,
    request: ConnectRpcAny<rpc::ResolveDomainRequest>,
) -> Result<ConnectRpcAny<rpc::ResolveDomainResponse>, CrpcError> {
    let codec = request.codec();

    let request = request.into_inner().try_into_model().map_err(|err| {
        tracing::debug!("Rejecting a resolve request: {err}");
        CrpcError::new(CrpcErrorCode::InvalidArgument, err.to_string())
    })?;

    match handler.resolve_domain(request, SystemTime::now()).await {
        Ok(res) => Ok(ConnectRpcAny::from_parts(res.into(), codec)),
        Err(ResolveDomainError::NotFound(msg)) => Err(CrpcError::new(CrpcErrorCode::NotFound, msg)),
        Err(ResolveDomainError::Unavailable(err)) => {
            tracing::info!(?err, "Resolve request failed");
            Err(CrpcError::new(
                CrpcErrorCode::Unavailable,
                "the DNS lookup failed".to_owned(),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::IpAddr,
        sync::Mutex,
        time::{Duration, UNIX_EPOCH},
    };

    use axum::{
        body::Body,
        http::{Request, Response, StatusCode, header},
    };
    use buffa::Message as _;
    use snap_tokens::v1::WAP_SPONSOR_DSTS_CLAIM;
    use tower::ServiceExt as _;

    use super::*;
    use crate::pg_wap::{
        crpc::model::{
            AuthorizeTargetsRequest, AuthorizeTargetsResponse, ResolveDomainRequest,
            ResolveDomainResponse,
        },
        sni::CustomerDomain,
        test_util::{client_ip, sni},
    };

    const WAP_ID: &str = "wap-1";
    const DATA_PLANE_PORT: u16 = 8443;
    /// The expiry the [`MockHandler`] hands out, as seconds since the UNIX epoch.
    const EXPIRY_SECS: u64 = 1_800;

    /// Records the address, sponsor, and request it was called with, and hands out a fixed grant,
    /// or fails with `error`.
    struct MockHandler {
        request: Mutex<Option<(IpAddr, Sponsor, AuthorizeTargetsRequest)>>,
        error: Option<fn() -> AuthorizeTargetsError>,
    }

    impl MockHandler {
        fn new() -> Arc<Self> {
            Self::with_error(None)
        }

        fn failing() -> Arc<Self> {
            Self::with_error(Some(|| {
                AuthorizeTargetsError::Internal(anyhow::anyhow!("set to fail"))
            }))
        }

        fn not_sponsoring() -> Arc<Self> {
            Self::with_error(Some(|| {
                AuthorizeTargetsError::NotSponsored("no sponsor".to_owned())
            }))
        }

        fn with_error(error: Option<fn() -> AuthorizeTargetsError>) -> Arc<Self> {
            Arc::new(Self {
                request: Mutex::new(None),
                error,
            })
        }

        /// The address and request the handler was called with.
        fn request(&self) -> (IpAddr, AuthorizeTargetsRequest) {
            let (ip, _, request) = self.call().expect("the handler was called");

            (ip, request)
        }

        /// The sponsor the handler was called with.
        fn sponsor(&self) -> Sponsor {
            let (_, sponsor, _) = self.call().expect("the handler was called");

            sponsor
        }

        /// The arguments of the call, or `None` if nobody called the handler.
        fn call(&self) -> Option<(IpAddr, Sponsor, AuthorizeTargetsRequest)> {
            self.request.lock().unwrap().take()
        }
    }

    #[async_trait::async_trait]
    impl ControlServiceAPIHandler for MockHandler {
        fn authorize_targets(
            &self,
            client_ip: IpAddr,
            sponsor: Sponsor,
            request: AuthorizeTargetsRequest,
            _now: SystemTime,
        ) -> Result<AuthorizeTargetsResponse, AuthorizeTargetsError> {
            *self.request.lock().unwrap() = Some((client_ip, sponsor, request));

            if let Some(error) = self.error {
                return Err(error());
            }

            Ok(AuthorizeTargetsResponse {
                client_ip,
                wap_id: WAP_ID.to_owned(),
                data_plane_port: DATA_PLANE_PORT,
                expiry_time: UNIX_EPOCH + Duration::from_secs(EXPIRY_SECS),
            })
        }

        /// Resolves `wap.example.com` to [`RESOLVED_ISD_AS`], fails for `timeout.example.com`,
        /// and finds nothing for every other domain.
        async fn resolve_domain(
            &self,
            request: ResolveDomainRequest,
            _now: SystemTime,
        ) -> Result<ResolveDomainResponse, ResolveDomainError> {
            match request.domain.as_str() {
                "wap.example.com" => {
                    Ok(ResolveDomainResponse {
                        isd_ases: vec![RESOLVED_ISD_AS.parse().unwrap()],
                    })
                }
                "timeout.example.com" => {
                    Err(ResolveDomainError::Unavailable(anyhow::anyhow!("timeout")))
                }
                domain => {
                    Err(ResolveDomainError::NotFound(format!(
                        "nothing for {domain}"
                    )))
                }
            }
        }
    }

    /// The ISD-AS the [`MockHandler`] resolves `wap.example.com` to.
    const RESOLVED_ISD_AS: &str = "1-ff00:0:110";

    /// The address the requests in these tests come from.
    fn client_addr() -> SocketAddr {
        SocketAddr::new(client_ip(), 54321)
    }

    /// Posts `request` to the `AuthorizeTargets` endpoint of a router serving `handler`, with the
    /// [`sponsoring_claims`].
    async fn call(
        handler: Arc<MockHandler>,
        request: rpc::AuthorizeTargetsRequest,
    ) -> Response<Body> {
        call_with_claims(handler, request, Some(sponsoring_claims())).await
    }

    /// Posts `request` to the `AuthorizeTargets` endpoint of a router serving `handler`, with
    /// `claims` as the claims of the SNAP token.
    async fn call_with_claims(
        handler: Arc<MockHandler>,
        request: rpc::AuthorizeTargetsRequest,
        claims: Option<AnyClaims>,
    ) -> Response<Body> {
        call_method(handler, AUTHORIZE_TARGETS, request.encode_to_vec(), claims).await
    }

    /// Posts the encoded `body` to the `method` endpoint of a router serving `handler`.
    ///
    /// If `claims` is `None`, the request has no SNAP token claims, as if the auth middleware were
    /// missing.
    async fn call_method(
        handler: Arc<MockHandler>,
        method: &str,
        body: Vec<u8>,
        claims: Option<AnyClaims>,
    ) -> Response<Body> {
        let mut http_request = Request::builder()
            .method("POST")
            .uri(format!("{SERVICE_PATH}{method}"))
            .header(header::CONTENT_TYPE, "application/proto")
            .body(Body::from(body))
            .expect("a valid request");

        // The router is served with `into_make_service_with_connect_info` in production, which is
        // what puts this extension in place.
        http_request
            .extensions_mut()
            .insert(ConnectInfo(client_addr()));

        // The auth middleware puts the claims of the checked SNAP token in place.
        if let Some(claims) = claims {
            http_request.extensions_mut().insert(claims);
        }

        nest_crpc_api(Router::new(), handler)
            .oneshot(http_request)
            .await
            .expect("the router is infallible")
    }

    async fn body_bytes(response: Response<Body>) -> Vec<u8> {
        axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("the body can be collected")
            .to_vec()
    }

    /// Calls the endpoint and expects it to fail, returning the connect RPC error.
    async fn call_expecting_error(
        handler: Arc<MockHandler>,
        request: rpc::AuthorizeTargetsRequest,
        want_status: StatusCode,
    ) -> CrpcError {
        let response = call(handler, request).await;
        assert_eq!(response.status(), want_status);

        serde_json::from_slice(&body_bytes(response).await).expect("a connect RPC error body")
    }

    /// A request granting nothing for the customer domain of [`sni`].
    fn request_for_sni() -> rpc::AuthorizeTargetsRequest {
        rpc::AuthorizeTargetsRequest {
            targets: [(
                sni().customer_domain().as_str().to_owned(),
                rpc::AuthSegments::default(),
            )]
            .into_iter()
            .collect(),
        }
    }

    /// The `pssid` of the claims in these tests.
    const PSSID: &str = "AAAAAAAAAAAAAAAAAAAAAAA";

    /// The claims of a SNAP token that sponsors the customer domain of [`sni`].
    fn sponsoring_claims() -> AnyClaims {
        let dsts = serde_json::to_string(&[sni().customer_domain().as_str()]).unwrap();

        claims_with_dsts(Some(dsts))
    }

    /// V1 claims with `dsts` as the string of the sponsor claim, or without the claim.
    fn claims_with_dsts(dsts: Option<String>) -> AnyClaims {
        let mut claims = serde_json::json!({
            "ver": 1,
            "iss": "ssr",
            "aud": "snap",
            "exp": 2_000_000_000,
            "nbf": 1_000,
            "iat": 1_000,
            "jti": "jti",
            "pssid": PSSID,
        });
        if let Some(dsts) = dsts {
            claims[WAP_SPONSOR_DSTS_CLAIM] = dsts.into();
        }

        serde_json::from_value(claims).expect("valid V1 claims")
    }

    #[tokio::test]
    async fn a_grant_is_handed_out_for_the_address_the_request_came_from() {
        let handler = MockHandler::new();

        let response = call(handler.clone(), request_for_sni()).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/proto"
        );

        let response =
            rpc::AuthorizeTargetsResponse::decode_from_slice(&body_bytes(response).await)
                .expect("a response message");
        assert_eq!(
            response,
            rpc::AuthorizeTargetsResponse {
                client_ip: client_ip().to_string(),
                wap_id: WAP_ID.to_owned(),
                data_plane_port: u32::from(DATA_PLANE_PORT),
                expiry_time: EXPIRY_SECS,
            }
        );

        let (authorized_ip, request) = handler.request();
        assert_eq!(
            authorized_ip,
            client_ip(),
            "the authorized address is the one the connection came from, not one the request \
             could name"
        );
        assert_eq!(
            request.targets.keys().collect::<Vec<_>>(),
            vec![&CustomerDomain::from(sni().customer_domain())],
            "the target is authorized under its customer domain"
        );
    }

    #[tokio::test]
    async fn a_request_that_cannot_be_converted_is_an_invalid_argument() {
        let error = call_expecting_error(
            MockHandler::new(),
            // A request without targets, see the `convert` tests for the other rejections.
            rpc::AuthorizeTargetsRequest::default(),
            StatusCode::BAD_REQUEST,
        )
        .await;

        assert_eq!(error.code, CrpcErrorCode::InvalidArgument);
    }

    #[tokio::test]
    async fn handler_passes_error_from_failing_handler() {
        let error = call_expecting_error(
            MockHandler::failing(),
            request_for_sni(),
            StatusCode::INTERNAL_SERVER_ERROR,
        )
        .await;

        assert_eq!(error.code, CrpcErrorCode::Internal);
        println!("error message: {}", error.message);
        assert_eq!(
            error.message, "internal error",
            "the endpoint returns the message of the handler"
        );
    }

    #[tokio::test]
    async fn should_answer_not_sponsored_with_permission_denied() {
        let error = call_expecting_error(
            MockHandler::not_sponsoring(),
            request_for_sni(),
            StatusCode::FORBIDDEN,
        )
        .await;

        assert_eq!(error.code, CrpcErrorCode::PermissionDenied);
        assert_eq!(error.message, "no sponsor");
    }

    #[tokio::test]
    async fn should_pass_the_sponsor_of_the_token_to_the_handler() {
        let handler = MockHandler::new();

        let response = call(handler.clone(), request_for_sni()).await;
        assert_eq!(response.status(), StatusCode::OK);

        assert_eq!(
            handler.sponsor(),
            Sponsor {
                pssid: PSSID.to_owned(),
                targets: [CustomerDomain::from(sni().customer_domain())].into(),
                valid_until: UNIX_EPOCH + Duration::from_secs(2_000_000_000),
            }
        );
    }

    #[tokio::test]
    async fn should_answer_permission_denied_and_not_call_the_handler_for_an_invalid_sponsor_claim()
    {
        // (case, the sponsor claim of the token)
        let cases = [
            ("no claim", None),
            ("not JSON", Some("not json")),
            ("no domain", Some("[]")),
        ];

        for (case, dsts) in cases {
            let handler = MockHandler::new();
            let claims = claims_with_dsts(dsts.map(str::to_owned));

            let response = call_with_claims(handler.clone(), request_for_sni(), Some(claims)).await;

            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{case}");
            let body = body_bytes(response).await;
            let error: CrpcError = serde_json::from_slice(&body).expect("a connect RPC error body");
            assert_eq!(error.code, CrpcErrorCode::PermissionDenied, "{case}");
            assert!(handler.call().is_none(), "{case}");
        }
    }

    #[tokio::test]
    async fn should_fail_the_request_if_the_auth_middleware_put_no_claims_in_place() {
        let handler = MockHandler::new();

        let response = call_with_claims(handler.clone(), request_for_sni(), None).await;

        assert!(!response.status().is_success(), "{}", response.status());
        assert!(handler.call().is_none());
    }

    /// Posts a resolve request for `domain`.
    async fn call_resolve(domain: &str) -> Response<Body> {
        let request = rpc::ResolveDomainRequest {
            domain: domain.to_owned(),
        };
        call_method(
            MockHandler::new(),
            RESOLVE_DOMAIN,
            request.encode_to_vec(),
            None,
        )
        .await
    }

    #[tokio::test]
    async fn a_resolved_domain_returns_its_isd_ases() {
        let response = call_resolve("wap.example.com").await;
        assert_eq!(response.status(), StatusCode::OK);

        let response = rpc::ResolveDomainResponse::decode_from_slice(&body_bytes(response).await)
            .expect("a response message");
        assert_eq!(response.isdas, vec![RESOLVED_ISD_AS]);
    }

    #[tokio::test]
    async fn resolve_errors_map_to_connect_codes() {
        for (domain, want_status, want_code) in [
            (
                "example",
                StatusCode::BAD_REQUEST,
                CrpcErrorCode::InvalidArgument,
            ),
            (
                "other.example.com",
                StatusCode::NOT_FOUND,
                CrpcErrorCode::NotFound,
            ),
            (
                "timeout.example.com",
                StatusCode::SERVICE_UNAVAILABLE,
                CrpcErrorCode::Unavailable,
            ),
        ] {
            let response = call_resolve(domain).await;
            assert_eq!(response.status(), want_status, "for {domain}");

            let error: CrpcError = serde_json::from_slice(&body_bytes(response).await)
                .expect("a connect RPC error body");
            assert_eq!(error.code, want_code, "for {domain}");
        }
    }
}
