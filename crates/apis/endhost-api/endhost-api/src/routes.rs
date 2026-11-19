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
//! Endhost API endpoint definitions and endpoint handlers.

use std::sync::Arc;

use axum::{extract::State, response::IntoResponse, routing::post};
use axum_connect_rpc::extractor::{ConnectRpc, ConnectRpcAny};
use endhost_api_models::{SegmentsDiscovery, SegmentsError, UnderlayDiscovery};
use endhost_api_protobuf::proto::scion::endhost::v1::{
    ListSegmentsRequest, ListSegmentsResponse, ListUnderlaysRequest, ListUnderlaysResponse,
};
use sciparse::identifier::isd_asn::IsdAsn;

/// Endhost API base path.
pub const ENDHOST_API_V1: &str = "scion.endhost.v1";

/// Underlay service.
pub const UNDERLAY_SERVICE: &str = "UnderlayService";
/// Segments service.
pub const SEGMENTS_SERVICE: &str = "SegmentsService";

/// List underlays endpoint.
pub const LIST_UNDERLAYS: &str = "/ListUnderlays";
/// List segments endpoint.
pub const LIST_SEGMENTS: &str = "/ListSegments";

/// Nests the endhost API routes into the provided `base_router`.
pub fn nest_endhost_api(
    base_router: axum::Router,
    underlay_service: Arc<dyn UnderlayDiscovery>,
    path_service: Arc<dyn SegmentsDiscovery>,
) -> axum::Router {
    let base_router = nest_underlay_api(base_router, underlay_service);
    nest_segments_api(base_router, path_service)
}

/// Nests the underlay service routes into the provided `base_router`.
///
/// The underlay service accepts the protobuf and the JSON codec, so that a browser can call it.
pub fn nest_underlay_api(
    base_router: axum::Router,
    underlay_service: Arc<dyn UnderlayDiscovery>,
) -> axum::Router {
    let underlay_router = axum::Router::new()
        .route(LIST_UNDERLAYS, post(list_underlays_handler))
        .with_state(underlay_service);
    base_router.nest(
        &service_path(ENDHOST_API_V1, UNDERLAY_SERVICE),
        underlay_router,
    )
}

/// Nests the segments service routes into the provided `base_router`.
pub fn nest_segments_api(
    base_router: axum::Router,
    path_service: Arc<dyn SegmentsDiscovery>,
) -> axum::Router {
    let segment_router = axum::Router::new()
        .route(LIST_SEGMENTS, post(list_segments_handler))
        .with_state(path_service);
    base_router.nest(
        &service_path(ENDHOST_API_V1, SEGMENTS_SERVICE),
        segment_router,
    )
}

async fn list_underlays_handler(
    State(underlay_service): State<Arc<dyn UnderlayDiscovery>>,
    request: ConnectRpcAny<ListUnderlaysRequest>,
) -> ConnectRpcAny<ListUnderlaysResponse> {
    tracing::info!(request = ?*request, "list_underlays request");
    let response: ListUnderlaysResponse = underlay_service
        .list_underlays(request.isd_as.map(IsdAsn::from).unwrap_or(IsdAsn::WILDCARD))
        .into();
    tracing::info!(response = ?response, "list_underlays response");
    request.reply(response)
}

// The error is an axum Response. We cannot make it smaller.
#[allow(clippy::result_large_err)]
async fn list_segments_handler(
    State(path_service): State<Arc<dyn SegmentsDiscovery>>,
    ConnectRpc(request): ConnectRpc<ListSegmentsRequest>,
) -> Result<ConnectRpc<ListSegmentsResponse>, axum::response::Response> {
    let (src, dst) = (
        IsdAsn::from(request.src_isd_as),
        IsdAsn::from(request.dst_isd_as),
    );
    tracing::debug!(?src, ?dst, page_size=?request.page_size, page_token=?request.page_token, "list_segments request");
    match path_service
        .list_segments(src, dst, request.page_size, request.page_token)
        .await
    {
        Ok(segments) => {
            let response: ListSegmentsResponse = segments.into();
            tracing::info!(
                num_core = response.core_segments.len(),
                num_up = response.up_segments.len(),
                num_down = response.down_segments.len(),
                "list_segments response"
            );
            Ok(ConnectRpc(response))
        }
        Err(SegmentsError::InvalidArgument(msg)) => {
            tracing::error!(src = %src, dst = %dst, error = %msg, "list_segments invalid argument");
            Err((axum::http::StatusCode::BAD_REQUEST, msg).into_response())
        }
        Err(SegmentsError::InternalError(msg)) => {
            tracing::error!(src = %src, dst = %dst, error = %msg, "list_segments internal error");
            Err((axum::http::StatusCode::INTERNAL_SERVER_ERROR, msg).into_response())
        }
        Err(err) => {
            tracing::error!(src = %src, dst = %dst, error = %err, "list_segments error");
            Err((
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                err.to_string(),
            )
                .into_response())
        }
    }
}

fn service_path(api: &str, service: &str) -> String {
    format!("/{api}.{service}")
}
