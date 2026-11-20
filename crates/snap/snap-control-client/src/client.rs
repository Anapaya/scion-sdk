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
//! Connect RPC client for the SNAP control plane API.

use std::{ops::Deref, sync::Arc};

use async_trait::async_trait;
use endhost_api_client::client::CrpcEndhostApiClient;
use reqwest_connect_rpc::{
    client::{CrpcClientCreationError, CrpcClientError},
    token_source::TokenSource,
};
use snap_control_models::{
    RpcSnapControlService, SnapDataPlane, proto::anapaya::snap::v1 as proto,
};
use snap_tun::client::SnapTunControlPlaneClient;
use url::Url;
use x25519_dalek::PublicKey;

/// Re-export the endhost API client and the reqwest connect RPC cllient.
pub mod re_export {
    pub use endhost_api_client::client::{CrpcEndhostApiClient, EndhostApiClient};
    pub use reqwest_connect_rpc::{
        client::{CrpcClientCreationError, CrpcClientError},
        token_source::*,
    };
}

/// SNAP control plane API trait.
#[async_trait]
pub trait ControlPlaneApi: Send + Sync {
    /// Get the SNAP data plane address.
    async fn get_data_plane_address(&self) -> Result<SnapDataPlane, CrpcClientError>;

    /// Register a static identity for a snaptun connection.
    async fn register_snaptun_identity(
        &self,
        initiator_identity: PublicKey,
        psk_share: Option<[u8; 32]>,
    ) -> Result<Option<[u8; 32]>, CrpcClientError>;
}

/// Connect RPC client for the SNAP control plane API.
pub struct CrpcSnapControlClient {
    client: CrpcEndhostApiClient,
}

impl Deref for CrpcSnapControlClient {
    type Target = CrpcEndhostApiClient;

    fn deref(&self) -> &Self::Target {
        &self.client
    }
}

impl CrpcSnapControlClient {
    /// Creates a new client with default settings
    pub fn new(base_url: &Url) -> Result<Self, CrpcClientCreationError> {
        let client = CrpcEndhostApiClient::new(base_url)?;
        Ok(Self { client })
    }

    /// Creates a new client with the provided `reqwest::Client`.
    pub fn new_with_client(
        base_url: &Url,
        client: reqwest::Client,
    ) -> Result<Self, CrpcClientCreationError> {
        Ok(Self {
            client: CrpcEndhostApiClient::new_with_client(base_url, client)?,
        })
    }

    /// Uses the provided token source for authentication.
    pub fn use_token_source(&mut self, token_source: Arc<dyn TokenSource>) -> &mut Self {
        self.client.use_token_source(token_source);
        self
    }
}

#[async_trait]
impl ControlPlaneApi for CrpcSnapControlClient {
    async fn get_data_plane_address(&self) -> Result<SnapDataPlane, CrpcClientError> {
        let res: proto::GetSnapDataPlaneAddressResponse = self
            .client
            .unary_request::<proto::GetSnapDataPlaneAddressRequest, proto::GetSnapDataPlaneAddressResponse>(
                &format!(
                    "{}{}",
                    RpcSnapControlService::SERVICE_PATH,
                    RpcSnapControlService::GET_SNAP_DATA_PLANE_ADDRESS
                ),
                &proto::GetSnapDataPlaneAddressRequest::default(),
            )
            .await?;

        let data_plane = SnapDataPlane::try_from(res).map_err(|e| {
            CrpcClientError::DecodeError {
                context: "converting the data plane address response".into(),
                source: Some(e.into()),
                body: None,
            }
        })?;
        Ok(data_plane)
    }

    async fn register_snaptun_identity(
        &self,
        initiator_identity: PublicKey,
        psk_share: Option<[u8; 32]>,
    ) -> Result<Option<[u8; 32]>, CrpcClientError> {
        let res = self.client.unary_request::<proto::RegisterSnapTunIdentityRequest, proto::RegisterSnapTunIdentityResponse>(
            &format!(
                "{}{}",
                RpcSnapControlService::SERVICE_PATH,
                RpcSnapControlService::REGISTER_SNAPTUN_IDENTITY
            ),
            &proto::RegisterSnapTunIdentityRequest {
                initiator_static_x25519: initiator_identity.to_bytes().to_vec(),
                psk_share: psk_share.unwrap_or([0u8; 32]).to_vec(),
            },
        ).await?;
        let psk_share = if res.psk_share.as_slice() == [0u8; 32] {
            None
        } else {
            Some(res.psk_share.as_slice().try_into().map_err(
                |e: std::array::TryFromSliceError| {
                    CrpcClientError::DecodeError {
                        context: "psk share is not 32 bytes".into(),
                        source: Some(e.into()),
                        body: None,
                    }
                },
            )?)
        };
        Ok(psk_share)
    }
}

#[async_trait]
impl SnapTunControlPlaneClient for CrpcSnapControlClient {
    async fn register_identity(
        &self,
        initiator_identity: PublicKey,
        psk_share: Option<[u8; 32]>,
    ) -> Result<Option<[u8; 32]>, CrpcClientError> {
        self.register_snaptun_identity(initiator_identity, psk_share)
            .await
    }
}
