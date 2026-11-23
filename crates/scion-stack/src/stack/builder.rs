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
//! SCION stack builder.

mod priority_connect;

use std::{borrow::Cow, fmt, net, sync::Arc, time::Duration};

use endhost_api_client::client::{CrpcEndhostApiClient, EndhostApiClient};
use rand::seq::{IndexedRandom, SliceRandom};
use reqwest_connect_rpc::{
    client::{CrpcClientCreationError, CrpcClientError},
    token_source::{TokenSource, static_token::StaticTokenSource},
};
use scion_sdk_utils::backoff::ExponentialBackoff;
use url::Url;
use x25519_dalek::StaticSecret;

pub use crate::underlays::udp::{OutboundIpResolver, TargetAddrOutboundIpResolver};
use crate::{
    ea_source::{
        EndhostApiSource, EndhostApiSourceError, StaticEndhostApiDiscovery, StaticEndhostApis,
    },
    path::fetcher::{EndhostApiSegmentFetcher, traits::SegmentFetcher},
    stack::{ScionStack, failover_client::FailoverEndhostApiClient},
    underlays::{
        SnapSocketConfig, UnderlayStack,
        discovery::{
            DiscoveredUnderlays, PeriodicUnderlayDiscovery, UnderlayDiscovery, discover_underlays,
        },
    },
};

const DEFAULT_UDP_NEXT_HOP_RESOLVER_FETCH_INTERVAL: Duration = Duration::from_secs(600);
const DEFAULT_ENDHOST_API_DISCOVERY_MAX_GROUPS: usize = 5;
const DEFAULT_ENDHOST_API_DISCOVERY_APIS_PER_GROUP: usize = 2;
const DEFAULT_ENDHOST_API_DISCOVERY_PER_GROUP_DELAY: Duration = Duration::from_millis(500);
const DEFAULT_ENDHOST_API_FAILOVER_TIMEOUT: Duration = Duration::from_secs(3);

/// Factory that builds the UDP underlay's outbound IP resolver from the selected endhost API URL.
type OutboundIpResolverFactory = Box<dyn FnOnce(Url) -> Arc<dyn OutboundIpResolver> + Send>;

/// Builder for creating a [`ScionStack`].
///
/// A SNAP token is valid for one stack at a time. If two stacks use the same token at the same
/// time, the SNAP forwards the traffic of only one of them. Do not give the same token or token
/// source to two stacks that run at the same time.
///
/// # Example
///
/// ```no_run
/// use anapaya_aa_client::AnapayaAaTokenSource;
/// use scion_stack::stack::builder::ScionStackBuilder;
/// use url::Url;
///
/// async fn setup_scion_stack() {
///     let control_plane_url: Url = "http://127.0.0.1:1234".parse().unwrap();
///     let aa_url: Url = "https://auth.scion.anapaya.net".parse().unwrap();
///     let token_source = AnapayaAaTokenSource::new("aakey_...", &aa_url, "my-device-id").unwrap();
///
///     let scion_stack = ScionStackBuilder::new()
///         .with_endhost_api(control_plane_url)
///         .with_auth_token_source(token_source)
///         .build()
///         .await
///         .unwrap();
/// }
/// ```
pub struct ScionStackBuilder {
    crpc_client: Option<reqwest::Client>,
    endhost_api_token_source: Option<Arc<dyn TokenSource>>,
    auth_token_source: Option<Arc<dyn TokenSource>>,
    endhost_api_source: Arc<dyn EndhostApiSource>,
    preferred_underlay: PreferredUnderlay,
    endhost_api_discovery: EndhostApiDiscoveryConfig,
    endhost_api_failover_timeout: Duration,
    snap: SnapUnderlayConfig,
    udp: UdpUnderlayConfig,
}

impl ScionStackBuilder {
    /// Create a new [`ScionStackBuilder`].
    ///
    /// The stack uses the the endhost API to discover the available data planes.
    /// By default, udp dataplanes are preferred over snap dataplanes.
    #[must_use]
    pub fn new() -> Self {
        Self {
            crpc_client: None,
            endhost_api_token_source: None,
            auth_token_source: None,
            endhost_api_source: Arc::new(StaticEndhostApiDiscovery::global()),
            preferred_underlay: PreferredUnderlay::Udp,
            endhost_api_discovery: EndhostApiDiscoveryConfig::default(),
            endhost_api_failover_timeout: DEFAULT_ENDHOST_API_FAILOVER_TIMEOUT,
            snap: SnapUnderlayConfig::default(),
            udp: UdpUnderlayConfig::default(),
        }
    }

    /// Sets which underlay to prefer when discovering data planes, if both are available.
    ///
    /// Defaults to [`PreferredUnderlay::Udp`].
    #[must_use]
    pub fn with_preferred_underlay(mut self, preferred: PreferredUnderlay) -> Self {
        self.preferred_underlay = preferred;
        self
    }

    /// Set a custom CRPC client for discovering and connecting to data planes.
    ///
    /// Can be useful if no DNS resolution is possible, so the client can be configured with custom
    /// name resolution or with IP addresses directly.
    ///
    /// Set a timeout on `crpc_client`. The stack does not stop a request to an endhost API by
    /// itself. Without a timeout, a request to an endhost API that does not answer waits forever.
    #[must_use]
    pub fn with_crpc_client(mut self, crpc_client: reqwest::Client) -> Self {
        self.crpc_client = Some(crpc_client);
        self
    }

    /// Set a static endhost API
    ///
    /// Replaces existing endhost API source.
    ///
    /// See [`Self::with_endhost_api_discovery_source`] for more flexible configuration
    #[must_use]
    pub fn with_endhost_api(mut self, endhost_api_url: Url) -> Self {
        let source = StaticEndhostApis::new().add_group(vec![endhost_api_url]);
        self.endhost_api_source = Arc::new(source);

        self
    }

    /// Sets how the client will find its endhost APIs.
    ///
    /// If none is set, the stack will fall back to using the global discovery API.
    #[must_use]
    pub fn with_endhost_api_discovery_source(mut self, source: impl EndhostApiSource) -> Self {
        self.endhost_api_source = Arc::new(source);
        self
    }

    /// Set a token source to use for authentication with the endhost API.
    #[must_use]
    pub fn with_endhost_api_auth_token_source(mut self, source: impl TokenSource) -> Self {
        self.endhost_api_token_source = Some(Arc::new(source));
        self
    }

    /// Set a static token to use for authentication with the endhost API.
    #[must_use]
    pub fn with_endhost_api_auth_token(mut self, token: String) -> Self {
        self.endhost_api_token_source = Some(Arc::new(StaticTokenSource::from(token)));
        self
    }

    /// Set a token source to use for authentication both with the endhost API and the SNAP control
    /// plane.
    /// If a more specific token source is set, it takes precedence over this token source.
    #[must_use]
    pub fn with_auth_token_source(mut self, source: impl TokenSource) -> Self {
        self.auth_token_source = Some(Arc::new(source));
        self
    }

    /// Set a fixed token to use for authentication both with the endhost API and the SNAP control
    /// plane.
    ///
    /// The stack cannot renew a fixed token. When the token expires, authentication fails. Use
    /// [`with_auth_token_source`](Self::with_auth_token_source) with a token source that renews
    /// the token, for example
    /// [`AnapayaAaTokenSource`](https://docs.rs/anapaya-aa-client/latest/anapaya_aa_client/struct.AnapayaAaTokenSource.html).
    #[must_use]
    pub fn with_auth_token(mut self, token: String) -> Self {
        self.auth_token_source = Some(Arc::new(StaticTokenSource::from(token)));
        self
    }

    /// Set the maximum number of API groups to probe during endhost API
    /// discovery.
    ///
    /// Groups are ordered by priority; only the first `max_groups` non-empty
    /// groups returned by the discovery source are considered. Defaults to 5.
    #[must_use]
    pub fn with_endhost_api_discovery_max_groups(mut self, max_groups: usize) -> Self {
        self.endhost_api_discovery.max_groups = max_groups;
        self
    }

    /// Set the maximum number of APIs to probe per group during endhost API
    /// discovery.
    ///
    /// APIs are selected at random within each group. Setting this to a higher
    /// value increases redundancy at the cost of additional concurrent
    /// connections. Defaults to 2.
    ///
    /// After discovery, the stack fails over between all endhost APIs of the
    /// group that answered first, also the ones that discovery did not probe
    /// (see
    /// [`with_endhost_api_failover_timeout`](Self::with_endhost_api_failover_timeout)).
    #[must_use]
    pub fn with_anapaya_ead_apis_per_group(mut self, apis_per_group: usize) -> Self {
        self.endhost_api_discovery.apis_per_group = apis_per_group;
        self
    }

    /// Sets how long the stack waits for an endhost API before it sends a concurrent request to the
    /// next one.
    ///
    /// After an error, the stack asks the next endhost API at once. The slow request stays open,
    /// and the first answer that succeeds wins. The endhost API that gives this answer gets the
    /// next requests first.
    ///
    /// Defaults to 3 s.
    #[must_use]
    pub fn with_endhost_api_failover_timeout(mut self, failover_timeout: Duration) -> Self {
        self.endhost_api_failover_timeout = failover_timeout;
        self
    }

    /// Set the delay before APIs in group `k` begin connecting, measured from
    /// the start of discovery.
    ///
    /// Group `k` starts after `k × per_group_delay` **or** as soon as group
    /// `k-1` is fully exhausted, whichever comes first. A shorter delay reduces
    /// time-to-connect when a high-priority group is slow, at the cost of
    /// additional concurrent connections to lower-priority groups. Defaults to
    /// 500 ms.
    #[must_use]
    pub fn with_endhost_api_discovery_per_group_delay(mut self, per_group_delay: Duration) -> Self {
        self.endhost_api_discovery.per_group_delay = per_group_delay;
        self
    }

    /// Set SNAP underlay specific configuration for the SCION stack.
    #[must_use]
    pub fn with_snap_underlay_config(mut self, config: SnapUnderlayConfig) -> Self {
        self.snap = config;
        self
    }

    /// Set UDP underlay specific configuration for the SCION stack.
    #[must_use]
    pub fn with_udp_underlay_config(mut self, config: UdpUnderlayConfig) -> Self {
        self.udp = config;
        self
    }

    /// Build the SCION stack.
    ///
    /// # Returns
    ///
    /// A new SCION stack.
    pub async fn build(self) -> Result<ScionStack, BuildScionStackError> {
        let ScionStackBuilder {
            crpc_client,
            endhost_api_token_source,
            auth_token_source,
            endhost_api_source,
            preferred_underlay,
            endhost_api_discovery,
            endhost_api_failover_timeout,
            snap,
            udp,
        } = self;

        // Race a random sample of APIs from each of the first N groups,
        // staggered by group priority. Group k starts after k *
        // per_group_delay or when group k-1 is fully exhausted, whichever
        // comes first.
        let api_groups: Vec<Vec<Url>> = endhost_api_source
            .endhost_apis()
            .await?
            .into_iter()
            .map(|g| g.apis.into_iter().map(|a| a.address).collect::<Vec<_>>())
            .filter(|group| !group.is_empty())
            .take(endhost_api_discovery.max_groups)
            .collect();
        let sampled_groups: Vec<Vec<Url>> = {
            let mut rng = rand::rng();
            api_groups
                .iter()
                .map(|group| {
                    group
                        .sample(&mut rng, endhost_api_discovery.apis_per_group)
                        .cloned()
                        .collect()
                })
                .collect()
        };

        if api_groups.is_empty() {
            // Likely not transient, since it indicates a misconfiguration on client or server side.
            return Err(BuildScionStackError::EndhostApiSourceError(
                EndhostApiSourceError::new("endhost API discovery returned no APIs", false),
            ));
        }

        let token_source: Option<Arc<dyn TokenSource>> =
            endhost_api_token_source.or(auth_token_source.clone());
        let new_client = {
            let crpc_client = crpc_client.clone();
            move |url: &Url| {
                new_endhost_api_client(url, crpc_client.as_ref(), token_source.as_ref())
            }
        };
        let try_api = {
            let new_client = new_client.clone();
            move |(_, url): (usize, Url)| try_endhost_api(new_client(&url))
        };

        // Each item carries the index of its group, so that the stack knows the group of the
        // endhost API that answers first.
        let indexed_groups: Vec<Vec<(usize, Url)>> = sampled_groups
            .iter()
            .enumerate()
            .map(|(group_idx, group)| group.iter().map(|url| (group_idx, url.clone())).collect())
            .collect();
        let ((group_idx, api_url), (selected_client, initial_underlays)) =
            priority_connect::try_priority_groups(
                indexed_groups,
                try_api,
                endhost_api_discovery.per_group_delay,
            )
            .await
            .map_err(|errors| {
                let errors = errors.into_iter().map(|((_, url), e)| (url, e)).collect();
                BuildScionStackError::AllEndhostApisFailed(AllEndhostApisFailed::new(errors))
            })?;
        tracing::info!(url=%api_url, "Selected endhost API");
        let endhost_api_client = Arc::new(failover_endhost_api_client(
            (api_url.clone(), selected_client),
            &api_groups[group_idx],
            new_client,
            endhost_api_failover_timeout,
        ));
        let underlay_discovery = PeriodicUnderlayDiscovery::new(
            endhost_api_client.clone(),
            initial_underlays,
            udp.udp_next_hop_resolver_fetch_interval,
            ExponentialBackoff::new(0.5, 10.0, 2.0, 0.5),
        );
        let segment_fetcher = EndhostApiSegmentFetcher::new(endhost_api_client.clone());

        // Resolve the outbound IP addresses for the UDP underlay sockets.
        // By default we assume that the interface used to reach the endhost API is the same as
        // the interface used to reach the data planes.
        let outbound_ip_resolver: Arc<dyn OutboundIpResolver> =
            (udp.outbound_ip_resolver_factory)(api_url);

        let underlay_stack = UnderlayStack::new(
            preferred_underlay,
            Arc::new(underlay_discovery),
            outbound_ip_resolver,
            snap.static_identity.unwrap_or_else(StaticSecret::random),
            SnapSocketConfig {
                crpc_client: snap.crpc_client.or(crpc_client),
                snap_token_source: snap.snap_token_source.or(auth_token_source),
            },
        );

        Ok(ScionStack::new(
            Some(endhost_api_client),
            Arc::new(segment_fetcher),
            Arc::new(underlay_stack),
        ))
    }

    /// Build a UDP-underlay SCION stack without endhost API.
    ///
    /// Unlike [`Self::build`], this performs no endhost-API discovery and contacts no endhost API
    /// at runtime. The caller supplies everything the stack would otherwise obtain from an
    /// endhost API:
    ///
    /// * `underlay_discovery` — the underlay topology, only UDP underlay is supported.
    /// * `outbound_ip_resolver` — the outbound IP resolver.
    /// * `default_segment_fetcher` — the path-segment source registered as the stack's default
    ///   [`SegmentFetcher`]. It is consulted by every socket unless that socket opts out via
    ///   [`crate::stack::SocketConfig::disable_default_segment_fetcher`].
    ///
    /// The resulting stack uses the UDP underlay only (no SNAP) and a freshly generated static
    /// identity.
    fn build_static_udp_underlay(
        underlay_discovery: Arc<dyn UnderlayDiscovery>,
        outbound_ip_resolver: Arc<dyn OutboundIpResolver>,
        default_segment_fetcher: Arc<dyn SegmentFetcher>,
    ) -> ScionStack {
        let underlay_stack = UnderlayStack::new(
            PreferredUnderlay::Udp,
            underlay_discovery,
            outbound_ip_resolver,
            StaticSecret::random(),
            SnapSocketConfig {
                crpc_client: None,
                snap_token_source: None,
            },
        );

        ScionStack::new(None, default_segment_fetcher, Arc::new(underlay_stack))
    }
}

impl Default for ScionStackBuilder {
    fn default() -> Self {
        Self::new()
    }
}

/// Creates a client for the endhost API at `url`.
fn new_endhost_api_client(
    url: &Url,
    crpc_client: Option<&reqwest::Client>,
    token_source: Option<&Arc<dyn TokenSource>>,
) -> Result<CrpcEndhostApiClient, CrpcClientCreationError> {
    let mut client = match crpc_client {
        Some(crpc_client) => CrpcEndhostApiClient::new_with_client(url, crpc_client.clone())?,
        None => CrpcEndhostApiClient::new(url)?,
    };
    if let Some(token_source) = token_source {
        client.use_token_source(token_source.clone());
    }
    Ok(client)
}

/// Gets the underlays from one endhost API during discovery.
async fn try_endhost_api(
    client: Result<CrpcEndhostApiClient, CrpcClientCreationError>,
) -> Result<(Arc<dyn EndhostApiClient>, DiscoveredUnderlays), ApiAttemptError> {
    let client: Arc<dyn EndhostApiClient> = Arc::new(client.map_err(ApiAttemptError::ClientSetup)?);
    let underlays = discover_underlays(client.as_ref())
        .await
        .map_err(ApiAttemptError::UnderlayDiscovery)?;
    Ok((client, underlays))
}

/// Creates the endhost API client of the stack.
///
/// The client first asks the `selected` endhost API. It can fail over to the other endhost APIs of
/// `group`, because the endhost APIs of one group offer the same data. The other endhost APIs are
/// in random order, so that the stacks of a group do not all fail over to the same endhost API.
fn failover_endhost_api_client(
    selected: (Url, Arc<dyn EndhostApiClient>),
    group: &[Url],
    new_client: impl Fn(&Url) -> Result<CrpcEndhostApiClient, CrpcClientCreationError>,
    failover_timeout: Duration,
) -> FailoverEndhostApiClient {
    let mut others: Vec<&Url> = group.iter().filter(|url| **url != selected.0).collect();
    others.shuffle(&mut rand::rng());
    let others: Vec<(Url, Arc<dyn EndhostApiClient>)> = others
        .into_iter()
        .filter_map(|url| {
            match new_client(url) {
                Ok(client) => Some((url.clone(), Arc::new(client) as Arc<dyn EndhostApiClient>)),
                Err(error) => {
                    tracing::warn!(%url, %error, "The stack does not use the endhost API");
                    None
                }
            }
        })
        .collect();
    FailoverEndhostApiClient::new(selected, others, failover_timeout)
}

impl ScionStack {
    /// Builds a UDP-underlay SCION stack without an endhost API.
    ///
    /// Unlike [`ScionStackBuilder::build`], this performs no endhost-API discovery and contacts no
    /// endhost API at runtime. The caller supplies everything the stack would otherwise obtain from
    /// an endhost API:
    ///
    /// * `underlay_discovery` — the underlay topology, only UDP underlay is supported.
    /// * `outbound_ip_resolver` — the outbound IP resolver.
    /// * `default_segment_fetcher` — the path-segment source registered as the stack's default
    ///   [`SegmentFetcher`]. It is consulted by every socket unless that socket opts out via
    ///   [`crate::stack::SocketConfig::disable_default_segment_fetcher`].
    ///
    /// The resulting stack uses the UDP underlay only (no SNAP) and a freshly generated static
    /// identity.
    #[must_use]
    pub fn static_udp_underlay(
        underlay_discovery: Arc<dyn UnderlayDiscovery>,
        outbound_ip_resolver: Arc<dyn OutboundIpResolver>,
        default_segment_fetcher: Arc<dyn SegmentFetcher>,
    ) -> ScionStack {
        ScionStackBuilder::build_static_udp_underlay(
            underlay_discovery,
            outbound_ip_resolver,
            default_segment_fetcher,
        )
    }
}

/// Build SCION stack errors.
#[derive(thiserror::Error, Debug)]
#[non_exhaustive]
pub enum BuildScionStackError {
    /// Discovery returned no underlay or no underlay was provided.
    #[error("no underlay available: {0}")]
    UnderlayUnavailable(Cow<'static, str>),
    /// All endhost APIs failed during client setup or underlay discovery.
    #[error(transparent)]
    AllEndhostApisFailed(#[from] AllEndhostApisFailed),
    /// Failed to retrieve any endhost APIs from the discovery source.
    #[error(transparent)]
    EndhostApiSourceError(#[from] EndhostApiSourceError),
    /// Error building the SNAP SCION stack.
    /// This error is only returned if a SNAP underlay is used.
    #[error(transparent)]
    Snap(#[from] BuildSnapScionStackError),
    /// Internal error, this should never happen.
    #[error("internal error")]
    Internal(#[source] Box<dyn std::error::Error + Send + Sync>),
}

impl BuildScionStackError {
    /// Returns whether the failure is transient, so that building the stack may succeed on retry.
    ///
    /// Prefer this over matching the variants: the enum is `#[non_exhaustive]`, so a new variant
    /// would silently fall into a caller's wildcard arm.
    #[must_use]
    pub fn is_transient(&self) -> bool {
        match self {
            // Discovery completed and reported no underlay, or none was configured to begin with.
            Self::UnderlayUnavailable(_) => false,
            Self::AllEndhostApisFailed(failed) => failed.is_transient(),
            Self::EndhostApiSourceError(source) => source.is_transient(),
            Self::Snap(error) => error.is_transient(),
            // Not a condition of the network or the server, so it holds on a retry.
            Self::Internal(_) => false,
        }
    }
}

/// Build SNAP SCION stack errors.
///
/// The underlying cause of the client/discovery variants is available through
/// [`std::error::Error::source`]; the concrete source types are intentionally not exposed.
#[derive(thiserror::Error, Debug)]
#[non_exhaustive]
pub enum BuildSnapScionStackError {
    /// Discovery returned no SNAP data plane.
    #[error("no SNAP data plane available: {0}")]
    DataPlaneUnavailable(Cow<'static, str>),
    /// Error setting up the SNAP control plane client.
    #[error("control plane client setup error")]
    ControlPlaneClientSetup(#[source] Box<dyn std::error::Error + Send + Sync>),
    /// Error making the data plane discovery request to the SNAP control plane.
    #[error("data plane discovery request error")]
    DataPlaneDiscovery(#[source] Box<dyn std::error::Error + Send + Sync>),
}

impl BuildSnapScionStackError {
    /// Returns whether the failure is transient, so that building the stack may succeed on retry.
    ///
    /// Prefer this over matching the variants: the enum is `#[non_exhaustive]`, so a new variant
    /// would silently fall into a caller's wildcard arm.
    #[must_use]
    pub fn is_transient(&self) -> bool {
        match self {
            // Discovery completed and reported that the SNAP has no data plane to hand out.
            Self::DataPlaneUnavailable(_) => false,
            // Both talk to the SNAP control plane, so they fail while it is unreachable.
            Self::ControlPlaneClientSetup(_) | Self::DataPlaneDiscovery(_) => true,
        }
    }
}

/// Error returned when every attempted endhost API fails.
///
/// Formats as a single-line summary suitable for use in structured logs.
#[derive(Debug)]
pub struct AllEndhostApisFailed {
    failures: Vec<(Url, ApiAttemptError)>,
}

impl AllEndhostApisFailed {
    pub(crate) fn new(failures: Vec<(Url, ApiAttemptError)>) -> Self {
        Self { failures }
    }

    /// The per-API failures, in the order the APIs were attempted.
    #[must_use]
    pub fn failures(&self) -> &[(Url, ApiAttemptError)] {
        &self.failures
    }

    /// Returns whether every attempt failed for a transient reason (e.g. a connection error), so
    /// building the stack may succeed on retry.
    #[must_use]
    pub fn is_transient(&self) -> bool {
        !self.failures.is_empty() && self.failures.iter().all(|(_, err)| err.is_transient())
    }
}

impl fmt::Display for AllEndhostApisFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "all {} endhost API(s) failed", self.failures.len())?;
        let mut sep = ": ";
        for (url, err) in &self.failures {
            write!(f, "{sep}{url} ({err})")?;
            sep = "; ";
        }
        Ok(())
    }
}

impl std::error::Error for AllEndhostApisFailed {}

/// Error for a single endhost API connection attempt.
///
/// Use [`is_transient`](ApiAttemptError::is_transient) to decide whether a retry may help.
#[derive(thiserror::Error, Debug)]
#[non_exhaustive]
pub enum ApiAttemptError {
    /// The API client could not be instantiated.
    #[error("client setup: {0}")]
    ClientSetup(#[source] CrpcClientCreationError),
    /// Underlay discovery against the API failed (e.g. server unreachable).
    #[error("underlay discovery: {0}")]
    UnderlayDiscovery(#[source] CrpcClientError),
}

impl ApiAttemptError {
    /// Returns whether the failure is transient and a retry may help.
    ///
    /// Prefer this over matching the variants: the enum is `#[non_exhaustive]`, so a new variant
    /// would silently fall into a caller's wildcard arm.
    #[must_use]
    pub fn is_transient(&self) -> bool {
        match self {
            Self::ClientSetup(error) => error.is_transient(),
            Self::UnderlayDiscovery(error) => error.is_transient(),
        }
    }
}

/// Configuration for endhost API discovery during stack building.
///
/// Controls how many API groups and endpoints are probed in parallel, and
/// how long to wait before falling through to the next priority group.
pub struct EndhostApiDiscoveryConfig {
    /// Maximum number of API groups to consider, in priority order.
    max_groups: usize,
    /// Maximum number of APIs to probe per group, selected at random.
    apis_per_group: usize,
    /// Delay before group `k` begins connecting (`k × per_group_delay`),
    /// unless the previous group is exhausted sooner.
    per_group_delay: Duration,
}

impl Default for EndhostApiDiscoveryConfig {
    fn default() -> Self {
        Self {
            max_groups: DEFAULT_ENDHOST_API_DISCOVERY_MAX_GROUPS,
            apis_per_group: DEFAULT_ENDHOST_API_DISCOVERY_APIS_PER_GROUP,
            per_group_delay: DEFAULT_ENDHOST_API_DISCOVERY_PER_GROUP_DELAY,
        }
    }
}

/// Preferred underlay type (if available).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PreferredUnderlay {
    /// SNAP underlay.
    Snap,
    /// UDP underlay.
    Udp,
}

/// SNAP underlay configuration.
///
/// Construct with [`SnapUnderlayConfig::default`] and customize with the consuming `with_*`
/// methods, then pass to [`ScionStackBuilder::with_snap_underlay_config`].
#[derive(Default)]
pub struct SnapUnderlayConfig {
    crpc_client: Option<reqwest::Client>,
    snap_token_source: Option<Arc<dyn TokenSource>>,
    snap_dp_index: usize,
    /// Private key used for snap-tun connections. If unset, a random static identity is generated.
    static_identity: Option<StaticSecret>,
}

impl SnapUnderlayConfig {
    /// Sets a fixed token to use for authentication with the SNAP control plane.
    ///
    /// The stack cannot renew a fixed token. When the token expires, authentication fails. Use
    /// [`with_auth_token_source`](Self::with_auth_token_source) with a token source that renews
    /// the token.
    #[must_use]
    pub fn with_auth_token(mut self, token: String) -> Self {
        self.snap_token_source = Some(Arc::new(StaticTokenSource::from(token)));
        self
    }

    /// Sets a token source to use for authentication with the SNAP control plane.
    #[must_use]
    pub fn with_auth_token_source(mut self, source: impl TokenSource) -> Self {
        self.snap_token_source = Some(Arc::new(source));
        self
    }

    /// Sets a custom CRPC client for discovering and connecting to data planes.
    #[must_use]
    pub fn with_crpc_client(mut self, client: reqwest::Client) -> Self {
        self.crpc_client = Some(client);
        self
    }

    /// Sets the index of the SNAP data plane to use.
    #[must_use]
    pub fn with_snap_dp_index(mut self, dp_index: usize) -> Self {
        self.snap_dp_index = dp_index;
        self
    }

    /// Sets the static identity to use for snap-tun connections.
    ///
    /// If unset, a random static identity is generated.
    #[must_use]
    pub fn with_static_identity(mut self, identity: StaticSecret) -> Self {
        self.static_identity = Some(identity);
        self
    }
}

/// UDP underlay configuration.
///
/// Construct with [`UdpUnderlayConfig::default`] and customize with the consuming `with_*` methods,
/// then pass to [`ScionStackBuilder::with_udp_underlay_config`].
pub struct UdpUnderlayConfig {
    udp_next_hop_resolver_fetch_interval: Duration,
    outbound_ip_resolver_factory: OutboundIpResolverFactory,
}

impl Default for UdpUnderlayConfig {
    fn default() -> Self {
        Self {
            udp_next_hop_resolver_fetch_interval: DEFAULT_UDP_NEXT_HOP_RESOLVER_FETCH_INTERVAL,
            outbound_ip_resolver_factory: Box::new(move |url| {
                Arc::new(TargetAddrOutboundIpResolver::new(url, vec![]))
            }),
        }
    }
}

impl UdpUnderlayConfig {
    /// Sets the outbound IP addresses to use for the UDP underlay.
    ///
    /// If not set, the UDP underlay will use the local IP that can reach the endhost API.
    /// This is a convenience wrapper around [`Self::with_outbound_ip_resolver`] for a fixed set of
    /// addresses.
    #[must_use]
    pub fn with_outbound_ips(mut self, outbound_ips: Vec<net::IpAddr>) -> Self {
        self.outbound_ip_resolver_factory =
            Box::new(move |_url| Arc::new(outbound_ips) as Arc<dyn OutboundIpResolver>);
        self
    }

    /// Sets a custom outbound IP resolver for the UDP underlay.
    ///
    /// Use this method when outbound IP resolution does not depend on the selected endhost API URL.
    /// If the resolver needs the endhost API URL, use [`Self::with_outbound_ip_resolver_factory`]
    /// instead.
    ///
    /// By default, [`TargetAddrOutboundIpResolver`] is used, which resolves the endhost API
    /// hostname via OS DNS.
    #[must_use]
    pub fn with_outbound_ip_resolver(
        mut self,
        resolver: impl OutboundIpResolver + 'static,
    ) -> Self {
        let resolver = Arc::new(resolver) as Arc<dyn OutboundIpResolver>;
        self.outbound_ip_resolver_factory = Box::new(move |_url| resolver.clone());
        self
    }

    /// Sets a factory that builds the UDP underlay's outbound IP resolver from the selected endhost
    /// API URL.
    ///
    /// The winning endhost API URL is only known once the stack connects during
    /// [`ScionStackBuilder::build`], so resolvers that depend on it must be constructed via this
    /// factory. The factory is invoked once with the selected URL.
    ///
    /// Use this when the hostname is only resolvable through a custom DNS override that is
    /// invisible to the OS resolver, or to provide a fully custom URL-aware resolution
    /// strategy. If the resolver does not need the URL, use [`Self::with_outbound_ip_resolver`]
    /// instead.
    #[must_use]
    pub fn with_outbound_ip_resolver_factory<F, R>(mut self, factory: F) -> Self
    where
        F: FnOnce(Url) -> R + Send + 'static,
        R: OutboundIpResolver + 'static,
    {
        self.outbound_ip_resolver_factory =
            Box::new(move |url| Arc::new(factory(url)) as Arc<dyn OutboundIpResolver>);
        self
    }

    /// Sets the interval at which the UDP next hop resolver fetches the next hops from the endhost
    /// API.
    #[must_use]
    pub fn with_udp_next_hop_resolver_fetch_interval(mut self, fetch_interval: Duration) -> Self {
        self.udp_next_hop_resolver_fetch_interval = fetch_interval;
        self
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use reqwest::header;
    use reqwest_connect_rpc::{client::CrpcClientError, token_source::TokenSourceError};
    use url::Url;

    use super::*;

    fn connection_error() -> CrpcClientError {
        CrpcClientError::ConnectionError {
            context: Cow::Borrowed("test"),
            source: Box::new(std::io::Error::other("boom")),
        }
    }

    fn non_connection_error() -> CrpcClientError {
        CrpcClientError::DecodeError {
            context: Cow::Borrowed("test"),
            source: Some(Box::new(std::io::Error::other("boom"))),
            body: None,
        }
    }

    fn client_creation_error() -> CrpcClientCreationError {
        CrpcClientCreationError::InvalidUserAgent {
            user_agent: "in\nvalid".to_owned(),
            source: header::HeaderValue::from_str("in\nvalid").expect_err("invalid header value"),
        }
    }

    fn token_error(error: TokenSourceError) -> ApiAttemptError {
        ApiAttemptError::UnderlayDiscovery(CrpcClientError::TokenSourceError(error))
    }

    fn api_url() -> Url {
        "http://endhost-api.example.org".parse().unwrap()
    }

    /// A refused credential holds on a retry, an unreachable token service does not. The HTTP/3
    /// client reports `is_transient` to its callers, so this is what tells an application whether
    /// to try again.
    #[test]
    fn a_token_failure_carries_the_transience_of_its_cause() {
        let refused = BuildScionStackError::from(AllEndhostApisFailed::new(vec![(
            api_url(),
            token_error(TokenSourceError::rejected("revoked")),
        )]));
        assert!(!refused.is_transient());

        let unreachable = BuildScionStackError::from(AllEndhostApisFailed::new(vec![(
            api_url(),
            token_error(TokenSourceError::unavailable("no route")),
        )]));
        assert!(unreachable.is_transient());
    }

    #[test]
    fn api_attempt_error_transient_classification() {
        // A connection-level discovery failure is transient.
        assert!(ApiAttemptError::UnderlayDiscovery(connection_error()).is_transient());
        // Any other discovery failure is not.
        assert!(!ApiAttemptError::UnderlayDiscovery(non_connection_error()).is_transient());
        // Client setup failures are configuration errors, never transient.
        assert!(!ApiAttemptError::ClientSetup(client_creation_error()).is_transient());
    }

    #[test]
    fn all_endhost_apis_failed_transient_classification() {
        let url: Url = "http://example.com".parse().expect("valid url");

        // An empty failure set is not transient (there was nothing to retry).
        assert!(!AllEndhostApisFailed::new(vec![]).is_transient());

        // All-transient failures are transient.
        assert!(
            AllEndhostApisFailed::new(vec![(
                url.clone(),
                ApiAttemptError::UnderlayDiscovery(connection_error()),
            )])
            .is_transient()
        );

        // A single non-transient failure makes the whole set non-transient.
        assert!(
            !AllEndhostApisFailed::new(vec![
                (
                    url.clone(),
                    ApiAttemptError::UnderlayDiscovery(connection_error()),
                ),
                (
                    url,
                    ApiAttemptError::UnderlayDiscovery(non_connection_error())
                ),
            ])
            .is_transient()
        );
    }
}
