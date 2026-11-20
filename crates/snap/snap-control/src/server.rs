// Copyright 2025 Anapaya Systems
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
//! SNAP control plane API server.

use std::{sync::Arc, time::Duration};

use axum::{BoxError, Router, error_handling::HandleErrorLayer};
use endhost_api::routes::{nest_segments_api, nest_underlay_api};
use endhost_api_models::{
    SegmentsDiscovery,
    underlays::{ScionRouter, Underlays},
};
use http::{Method, StatusCode, header};
use scion_sdk_observability::info_trace_layer;
use sciparse::identifier::isd_asn::IsdAsn;
use snap_control_models::SnapDataPlaneResolver;
use tower::{ServiceBuilder, timeout::TimeoutLayer};
use tower_http::cors::{AllowOrigin, CorsLayer};
use url::Url;

use crate::{
    api::crpc::nest_crpc_api,
    pg_wap::crpc::model::ControlServiceAPIHandler,
    server::{
        auth::AuthMiddlewareLayer,
        identity_registry::SnapTunIdentityRegistry,
        metrics::{Metrics, PrometheusMiddlewareLayer},
        underlays::UnderlayDiscovery,
    },
};

pub mod auth;
pub mod identity_registry;
pub mod jwks_key_store;
pub mod metrics;
pub mod state;
pub mod token_verifier;
pub mod underlays;

pub use token_verifier::SnapTokenVerifier;

const CONTROL_PLANE_API_TIMEOUT: Duration = Duration::from_secs(30);

/// How long a browser can keep the answer to a CORS preflight request.
const CORS_MAX_AGE: Duration = Duration::from_secs(3600);

/// Builds the SNAP control plane router.
pub fn build_router<UD, SL, SR, IR>(
    underlay_discovery: UD,
    snap_cp_api: Url,
    segment_lister: SL,
    snap_resolver: SR,
    identity_registry: Arc<IR>,
    wap_control_api: Option<Arc<dyn ControlServiceAPIHandler>>,
    token_verifier: SnapTokenVerifier,
    metrics: Metrics,
) -> std::io::Result<Router>
where
    UD: UnderlayDiscovery + 'static + Send + Sync,
    SL: SegmentsDiscovery + 'static + Send + Sync,
    SR: SnapDataPlaneResolver + 'static + Send + Sync,
    IR: SnapTunIdentityRegistry + 'static + Send + Sync,
{
    // The underlay service and the WAP CP are the routes that a website calls. Each one is a
    // sub-router, so that the CORS policy applies only to these routes.
    let mut router = nest_underlay_api(
        Router::new(),
        Arc::new(UnderlayDiscoveryAdapter::new(
            Arc::new(underlay_discovery),
            snap_cp_api,
        )),
    )
    .layer(AuthMiddlewareLayer::new(token_verifier.clone()))
    .layer(browser_cors_layer());

    // Create a sub-router for authenticated endpoints
    let mut auth_router = Router::new();
    auth_router = nest_segments_api(auth_router, Arc::new(segment_lister));
    auth_router = nest_crpc_api(auth_router, Arc::new(snap_resolver), identity_registry);
    auth_router = auth_router
        .layer(ServiceBuilder::new().layer(AuthMiddlewareLayer::new(token_verifier.clone())));

    if let Some(wap_control_api) = wap_control_api {
        let crpc_api_router =
            crate::pg_wap::crpc::api::nest_crpc_api(Router::new(), wap_control_api)
                .layer(AuthMiddlewareLayer::new(token_verifier))
                .layer(browser_cors_layer());

        router = router.merge(crpc_api_router);
    }

    // Merge the authenticated router into the main router
    router = router.merge(auth_router);

    // Apply common middlewares to ALL routes (error handling, tracing, timeout, metrics)
    router = router.layer(
        ServiceBuilder::new()
            .layer(HandleErrorLayer::new(|err: BoxError| {
                async move {
                    tracing::error!(error=%err, "Control plane API error");
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("Unhandled error: {err}"),
                    )
                }
            }))
            .layer(info_trace_layer())
            .layer(TimeoutLayer::new(CONTROL_PLANE_API_TIMEOUT))
            .layer(PrometheusMiddlewareLayer::new(metrics)),
    );
    Ok(router)
}

/// The CORS policy of the routes that a website calls.
///
/// Any origin can call these routes, because the SNAP token authorizes each call and the browser
/// sends no cookies. Apply the layer outside the authentication layer, because a preflight request
/// carries no token.
///
/// The policy names the allowed headers, because `Access-Control-Allow-Headers: *` does not cover
/// `Authorization`.
fn browser_cors_layer() -> CorsLayer {
    CorsLayer::new()
        .allow_methods([Method::POST])
        .allow_headers([header::CONTENT_TYPE, header::AUTHORIZATION])
        .allow_origin(AllowOrigin::mirror_request())
        .max_age(CORS_MAX_AGE)
}

/// Adapter implementing UnderlayDiscovery for any DataPlaneDiscovery.
struct UnderlayDiscoveryAdapter<T: UnderlayDiscovery> {
    underlay_discovery: Arc<T>,
    snap_cp_api: Url,
}

impl<T: UnderlayDiscovery> UnderlayDiscoveryAdapter<T> {
    fn new(underlay_discovery: Arc<T>, snap_cp_api: Url) -> Self {
        Self {
            underlay_discovery,
            snap_cp_api,
        }
    }
}

impl<T: UnderlayDiscovery> endhost_api_models::UnderlayDiscovery for UnderlayDiscoveryAdapter<T> {
    fn list_underlays(&self, isd_as: IsdAsn) -> Underlays {
        let dps = self.underlay_discovery.list_udp_underlays();
        let mut udp_underlay = Vec::new();
        for dp in dps {
            for router_as in dp.isd_ases {
                if isd_as != IsdAsn::WILDCARD && router_as.isd_as != isd_as {
                    continue;
                };

                udp_underlay.push(ScionRouter {
                    isd_as: router_as.isd_as,
                    internal_interface: dp.endpoint,
                    interfaces: router_as.interfaces.clone(),
                });
            }
        }

        let sus = self.underlay_discovery.list_snap_underlays();
        if sus.is_empty() {
            return Underlays {
                udp_underlay,
                snap_underlay: Vec::new(),
            };
        }

        let mut snap_underlay = Vec::new();
        let all_ases: Vec<IsdAsn> = sus.iter().flat_map(|su| su.isd_ases.clone()).collect();
        if isd_as == IsdAsn::WILDCARD || all_ases.contains(&isd_as) {
            snap_underlay.push(endhost_api_models::underlays::Snap {
                address: self.snap_cp_api.clone(),
                isd_ases: all_ases,
            });
        }

        Underlays {
            udp_underlay,
            snap_underlay,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::{IpAddr, SocketAddr},
        time::{Instant, SystemTime},
    };

    use axum::{
        body::{Body, to_bytes},
        http::{Request, Response},
    };
    use endhost_api_models::SegmentsError;
    use scion_sdk_observability::metrics::registry::MetricsRegistry;
    use sciparse::segment::SegmentsPage;
    use snap_control_models::SnapDataPlane;
    use snap_tokens::{
        AnyClaims,
        v0::{dummy_snap_token, insecure_const_snap_token_key_pair},
    };
    use tower::ServiceExt as _;

    use super::*;
    use crate::{
        pg_wap::crpc::model::{
            AuthorizeTargetsError, AuthorizeTargetsRequest, AuthorizeTargetsResponse,
            ResolveDomainError, ResolveDomainRequest, ResolveDomainResponse, Sponsor,
        },
        server::underlays::{SnapUnderlay, UdpUnderlay},
    };

    const LIST_UNDERLAYS: &str = "/scion.endhost.v1.UnderlayService/ListUnderlays";
    const LIST_SEGMENTS: &str = "/scion.endhost.v1.SegmentsService/ListSegments";
    const AUTHORIZE_TARGETS: &str = "/anapaya.wap.v1.WapControl/AuthorizeTargets";
    const SNAP_CP_API: &str = "https://snap.example.com:5001/";
    const ORIGIN: &str = "https://app.example.com";

    /// One SNAP data plane in the ISD-AS `1-ff00:0:110`.
    struct OneSnapUnderlay;

    impl UnderlayDiscovery for OneSnapUnderlay {
        fn list_snap_underlays(&self) -> Vec<SnapUnderlay> {
            vec![SnapUnderlay {
                address: SocketAddr::from(([10, 0, 0, 1], 9000)),
                isd_ases: vec!["1-ff00:0:110".parse().unwrap()],
            }]
        }

        fn list_udp_underlays(&self) -> Vec<UdpUnderlay> {
            Vec::new()
        }
    }

    struct NoSegments;

    #[async_trait::async_trait]
    impl SegmentsDiscovery for NoSegments {
        async fn list_segments(
            &self,
            _src: IsdAsn,
            _dst: IsdAsn,
            _page_size: i32,
            _page_token: String,
        ) -> Result<SegmentsPage, SegmentsError> {
            Err(SegmentsError::InternalError("no segments".into()))
        }
    }

    struct NoDataPlane;

    impl SnapDataPlaneResolver for NoDataPlane {
        fn get_data_plane_address(
            &self,
            _endhost_ip: IpAddr,
        ) -> Result<SnapDataPlane, (StatusCode, anyhow::Error)> {
            Err((StatusCode::NOT_FOUND, anyhow::anyhow!("no data plane")))
        }
    }

    struct NoIdentities;

    impl SnapTunIdentityRegistry for NoIdentities {
        fn register(
            &self,
            _now: Instant,
            _key: &str,
            _initiator_identity: [u8; 32],
            _psk_share: Option<[u8; 32]>,
            _lifetime: Duration,
            _claims: &AnyClaims,
        ) -> anyhow::Result<bool> {
            Ok(false)
        }

        fn remove_expired(&self, _now: Instant) {}
    }

    /// A WAP that the tests never call: the CORS layer answers a preflight request.
    struct UncalledWap;

    #[async_trait::async_trait]
    impl ControlServiceAPIHandler for UncalledWap {
        fn authorize_targets(
            &self,
            _client_ip: IpAddr,
            _sponsor: Sponsor,
            _request: AuthorizeTargetsRequest,
            _now: SystemTime,
        ) -> Result<AuthorizeTargetsResponse, AuthorizeTargetsError> {
            unreachable!("a preflight request does not reach the WAP")
        }

        async fn resolve_domain(
            &self,
            _request: ResolveDomainRequest,
            _now: SystemTime,
        ) -> Result<ResolveDomainResponse, ResolveDomainError> {
            unreachable!("a preflight request does not reach the WAP")
        }
    }

    /// A SNAP control plane router with the WAP.
    fn router() -> Router {
        let (_, decoding_key) = insecure_const_snap_token_key_pair();
        build_router(
            OneSnapUnderlay,
            Url::parse(SNAP_CP_API).unwrap(),
            NoSegments,
            NoDataPlane,
            Arc::new(NoIdentities),
            Some(Arc::new(UncalledWap)),
            SnapTokenVerifier::new(decoding_key),
            Metrics::new(&MetricsRegistry::new()),
        )
        .unwrap()
    }

    /// A `ListUnderlays` call with the SNAP token, an `Origin`, and `body` in `content_type`.
    async fn list_underlays(content_type: &str, body: Vec<u8>) -> Response<Body> {
        let request = Request::post(LIST_UNDERLAYS)
            .header(header::CONTENT_TYPE, content_type)
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", dummy_snap_token()),
            )
            .header(header::ORIGIN, ORIGIN)
            .body(Body::from(body))
            .unwrap();
        router().oneshot(request).await.unwrap()
    }

    /// A CORS preflight request for a JSON call with a token to `path`.
    async fn preflight(path: &str) -> Response<Body> {
        let request = Request::options(path)
            .header(header::ORIGIN, ORIGIN)
            .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
            .header(
                header::ACCESS_CONTROL_REQUEST_HEADERS,
                "authorization,content-type",
            )
            .body(Body::empty())
            .unwrap();
        router().oneshot(request).await.unwrap()
    }

    async fn body_bytes(response: Response<Body>) -> Vec<u8> {
        to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec()
    }

    /// Asserts that `response` allows a JSON call with a token from [`ORIGIN`], and nothing more.
    fn assert_browser_cors_policy(response: &Response<Body>) {
        let headers = response.headers();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(headers[header::ACCESS_CONTROL_ALLOW_ORIGIN], ORIGIN);
        assert_eq!(headers[header::ACCESS_CONTROL_ALLOW_METHODS], "POST");
        assert_eq!(
            headers[header::ACCESS_CONTROL_ALLOW_HEADERS],
            "content-type,authorization"
        );
        assert_eq!(headers[header::ACCESS_CONTROL_MAX_AGE], "3600");
        assert!(!headers.contains_key(header::ACCESS_CONTROL_ALLOW_CREDENTIALS));
    }

    #[tokio::test]
    async fn list_underlays_answers_json_with_cors_headers() {
        let response = list_underlays("application/json", b"{}".to_vec()).await;

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN],
            ORIGIN
        );
        let body: serde_json::Value = serde_json::from_slice(&body_bytes(response).await).unwrap();
        assert_eq!(body["snap"]["snaps"][0]["address"], SNAP_CP_API);
    }

    #[tokio::test]
    async fn list_underlays_still_answers_protobuf() {
        let response = list_underlays("application/proto", Vec::new()).await;

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "application/proto"
        );
        assert!(!body_bytes(response).await.is_empty());
    }

    #[tokio::test]
    async fn list_underlays_rejects_a_call_without_a_token() {
        let request = Request::post(LIST_UNDERLAYS)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ORIGIN, ORIGIN)
            .body(Body::from("{}"))
            .unwrap();

        let response = router().oneshot(request).await.unwrap();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn list_underlays_answers_a_preflight_without_a_token() {
        assert_browser_cors_policy(&preflight(LIST_UNDERLAYS).await);
    }

    #[tokio::test]
    async fn authorize_targets_answers_a_preflight_without_a_token() {
        assert_browser_cors_policy(&preflight(AUTHORIZE_TARGETS).await);
    }

    #[tokio::test]
    async fn list_segments_sends_no_cors_headers() {
        let response = preflight(LIST_SEGMENTS).await;

        assert!(
            !response
                .headers()
                .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
        );
    }
}
