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
//! Connect RPC API endpoint definitions and endpoint handlers.

use std::{
    sync::Arc,
    time::{Instant, SystemTime},
};

use axum::{
    Extension, Router,
    extract::{ConnectInfo, State},
};
use axum_connect_rpc::{
    error::{CrpcError, CrpcErrorCode},
    extractor::ConnectRpc,
};
use scion_sdk_token_validator::validator::Token;
use snap_control_models::{
    RpcSnapControlService, SnapDataPlaneResolver,
    proto::anapaya::snap::v1::{
        GetSnapDataPlaneAddressRequest, GetSnapDataPlaneAddressResponse,
        RegisterSnapTunIdentityRequest, RegisterSnapTunIdentityResponse,
    },
};
use snap_tokens::AnyClaims;
use x25519_dalek::PublicKey;

use crate::server::identity_registry::SnapTunIdentityRegistry;

/// Nests the SNAP control API routes into the provided `base_router`.
pub fn nest_crpc_api(
    router: axum::Router,
    snap_resolver: Arc<dyn SnapDataPlaneResolver>,
    identity_registrar: Arc<dyn SnapTunIdentityRegistry>,
) -> axum::Router {
    router.nest(
        RpcSnapControlService::SERVICE_PATH,
        Router::new()
            .route(
                RpcSnapControlService::GET_SNAP_DATA_PLANE_ADDRESS,
                axum::routing::post(get_snap_data_plane_address_handler),
            )
            .with_state(snap_resolver)
            .route(
                RpcSnapControlService::REGISTER_SNAPTUN_IDENTITY,
                axum::routing::post(register_snaptun_identity_handler),
            )
            .with_state(identity_registrar),
    )
}

async fn get_snap_data_plane_address_handler(
    State(rendezvous_hasher): State<Arc<dyn SnapDataPlaneResolver>>,
    _snap_token: Extension<AnyClaims>,
    ConnectInfo(addr): ConnectInfo<std::net::SocketAddr>,
    ConnectRpc(_request): ConnectRpc<GetSnapDataPlaneAddressRequest>,
) -> Result<ConnectRpc<GetSnapDataPlaneAddressResponse>, CrpcError> {
    let data_plane = rendezvous_hasher.get_data_plane_address(addr.ip())?;
    Ok(ConnectRpc(data_plane.into()))
}

async fn register_snaptun_identity_handler(
    State(identity_registry): State<Arc<dyn SnapTunIdentityRegistry>>,
    snap_token: Extension<AnyClaims>,
    ConnectInfo(_): ConnectInfo<std::net::SocketAddr>,
    ConnectRpc(request): ConnectRpc<RegisterSnapTunIdentityRequest>,
) -> Result<ConnectRpc<RegisterSnapTunIdentityResponse>, CrpcError> {
    let now = SystemTime::now();
    let lifetime = snap_token.0.exp_time().duration_since(now).map_err(|_| {
        CrpcError::new(
            CrpcErrorCode::InvalidArgument,
            "expiration time is in the past".to_string(),
        )
    })?;

    let initiator_identity = {
        let key_bytes: [u8; 32] = request
            .initiator_static_x25519
            .as_slice()
            .try_into()
            .map_err(|_| {
                CrpcError::new(
                    CrpcErrorCode::InvalidArgument,
                    "initiator identity is not 32 bytes".to_string(),
                )
            })?;
        PublicKey::from(key_bytes)
    };

    let psk_share: Option<[u8; 32]> = if request.psk_share.as_slice() == [0u8; 32] {
        None
    } else {
        Some(request.psk_share.as_slice().try_into().map_err(|_| {
            CrpcError::new(
                CrpcErrorCode::InvalidArgument,
                "psk share is not 32 bytes".to_string(),
            )
        })?)
    };

    let key = snap_token.jti();
    if !identity_registry
        .register(
            Instant::now(),
            &key,
            *initiator_identity.as_bytes(),
            psk_share,
            lifetime,
            &snap_token,
        )
        .map_err(|err| CrpcError::new(CrpcErrorCode::InvalidArgument, err.to_string()))?
    {
        tracing::info!(key, "re-registered identity");
    }
    Ok(ConnectRpc(RegisterSnapTunIdentityResponse {
        // XXX(uniquefine): PSK is not yet supported.
        psk_share: [0u8; 32].to_vec(),
    }))
}
