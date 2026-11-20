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
//! Models of the SNAP control plane API.

use std::net::{IpAddr, SocketAddr};

use http::StatusCode;
use url::Url;
use x25519_dalek::PublicKey;

/// RPC paths of the SNAP control service.
pub struct RpcSnapControlService;
impl RpcSnapControlService {
    /// Service path of the SNAP control service.
    pub const SERVICE_PATH: &'static str = "/anapaya.snap.v1.SnapControl";
    /// RPC path of the `GetSnapDataPlaneAddress` method, relative to [`Self::SERVICE_PATH`].
    pub const GET_SNAP_DATA_PLANE_ADDRESS: &'static str = "/GetSnapDataPlaneAddress";
    /// RPC path of the `RegisterSnapTunIdentity` method, relative to [`Self::SERVICE_PATH`].
    pub const REGISTER_SNAPTUN_IDENTITY: &'static str = "/RegisterSnapTunIdentity";
}

/// SNAP data plane discovery trait.
pub trait SnapDataPlaneResolver: Send + Sync {
    /// Get the SNAP data plane address for a given endhost IP address.
    fn get_data_plane_address(
        &self,
        endhost_ip: IpAddr,
    ) -> Result<SnapDataPlane, (StatusCode, anyhow::Error)>;
}

/// The SNAP data plane that serves an endhost.
///
/// The SNAP control plane returns it in the `GetSnapDataPlaneAddress` response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapDataPlane {
    /// The UDP endpoint (host:port) of the SNAP data plane.
    pub address: SocketAddr,
    /// The URL of the SNAPtun control plane API. This can be the same as the data plane address.
    // XXX(uniquefine): Make this required once all servers have been updated.
    pub snap_tun_control_address: Option<Url>,
    /// The static identity of the snaptun-ng server.
    // XXX(uniquefine): Make this required once all servers have been updated.
    pub snap_static_x25519: Option<PublicKey>,
}
