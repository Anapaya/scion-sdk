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

//! Conversions between the SNAP control plane models and their protobuf messages.

use std::net::{AddrParseError, SocketAddr};

use url::Url;
use x25519_dalek::PublicKey;

use crate::{model::SnapDataPlane, proto::anapaya::snap::v1 as rpc};

/// The error of a conversion from a `GetSnapDataPlaneAddressResponse` to a [`SnapDataPlane`].
#[derive(thiserror::Error, Debug)]
pub enum SnapDataPlaneFromRpcError {
    /// The data plane address is not a socket address.
    #[error("failed to parse data plane address: {0}")]
    ParseAddr(AddrParseError),
    /// The SNAPtun control address is neither a URL nor a socket address.
    #[error("failed to parse server control address: {0}")]
    ParseSnapTunControlAddr(AddrParseError),
    /// The static identity of the server is not 32 bytes long.
    #[error("server static identity is not 32 bytes")]
    InvalidServerStaticIdentityLength,
}

impl TryFrom<rpc::GetSnapDataPlaneAddressResponse> for SnapDataPlane {
    type Error = SnapDataPlaneFromRpcError;

    fn try_from(value: rpc::GetSnapDataPlaneAddressResponse) -> Result<Self, Self::Error> {
        let address = value
            .address
            .parse()
            .map_err(SnapDataPlaneFromRpcError::ParseAddr)?;

        let snap_tun_control_address = value
            .snap_tun_control_address
            .map(|address| {
                // Try to parse the address as a URL first.
                if let Ok(url) = Url::parse(&address) {
                    return Ok(url);
                }
                match address.parse::<SocketAddr>() {
                    Ok(addr) => {
                        let mut u = Url::parse("http://.").expect("parsing infallible URL failed");
                        let _ = u.set_ip_host(addr.ip());
                        let _ = u.set_port(Some(addr.port()));
                        Ok(u)
                    }
                    Err(e) => Err(SnapDataPlaneFromRpcError::ParseSnapTunControlAddr(e)),
                }
            })
            .transpose()?;

        let snap_static_x25519 = value
            .snap_static_x25519
            .map(|key| {
                TryInto::<[u8; 32]>::try_into(key.as_slice())
                    .map_err(|_| SnapDataPlaneFromRpcError::InvalidServerStaticIdentityLength)
                    .map(PublicKey::from)
            })
            .transpose()?;

        Ok(SnapDataPlane {
            address,
            snap_tun_control_address,
            snap_static_x25519,
        })
    }
}

impl From<SnapDataPlane> for rpc::GetSnapDataPlaneAddressResponse {
    fn from(value: SnapDataPlane) -> Self {
        rpc::GetSnapDataPlaneAddressResponse {
            address: value.address.to_string(),
            snap_tun_control_address: value
                .snap_tun_control_address
                .map(|address| address.to_string()),
            snap_static_x25519: value.snap_static_x25519.map(|key| key.to_bytes().to_vec()),
        }
    }
}
