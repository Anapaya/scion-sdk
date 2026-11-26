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

//! Fixtures shared by the tests of the individual primitives.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime},
};

use endhost_api_models::SegmentsError;
use scion_path_selection::issues::{IssueKind, SendError};
use sciparse::{
    address::ip_socket_addr::ScionSocketIpAddr,
    dataplane_path::standard::types::HopFieldMac,
    identifier::isd_asn::IsdAsn,
    payload::scmp::model::ScmpExternalInterfaceDown,
    reexport::p256,
    segment::{
        AsEntry, HopEntry, SegmentHopField, Segments, SegmentsPage, SignedPathSegment,
        UnsignedPathSegment,
    },
};

use super::{
    crpc::model::{AuthSegments, Sponsor},
    grants::{GrantManager, GrantManagerConfig, GrantedSegmentId},
    issues::IssueManager,
    paths::PathManager,
    segments::{SegmentManager, SegmentManagerConfig, SegmentStoreId},
};
use crate::pg_wap::sni::{CustomerDomainRef, WapSNI};

pub fn sni() -> WapSNI {
    WapSNI::new("id.wap.target.example.com".to_string()).unwrap()
}

pub fn other_sni() -> WapSNI {
    WapSNI::new("id.wap.other.example.com".to_string()).unwrap()
}

/// The `n`th SNI of an open ended family, each with its own customer domain.
///
/// No member of the family collides with [`sni`] or [`other_sni`].
pub fn nth_sni(n: usize) -> WapSNI {
    WapSNI::new(format!("id.wap.target{n}.example.com")).unwrap()
}

/// Interfaces of the up segment used by most tests.
pub const UP_IFS: (u16, u16) = (1, 2);
/// Interfaces of the core segment, which connects [`core_ia`] and [`other_core_ia`].
pub const CORE_IFS: (u16, u16) = (3, 4);
/// Interfaces of the down segment, which connects [`other_core_ia`] and [`other_leaf_ia`].
pub const DOWN_IFS: (u16, u16) = (5, 6);

pub fn client_ip() -> IpAddr {
    IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1))
}

/// A second client, for the cases where two IPs share something.
pub fn other_client_ip() -> IpAddr {
    IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 2))
}

/// A third client, for the cases where two clients already share something.
pub fn stranger_ip() -> IpAddr {
    IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 3))
}

/// The sponsor of the grants that the fixtures hand out, with a token that outlives every test.
pub fn sponsor() -> Sponsor {
    Sponsor {
        pssid: "pssid".to_owned(),
        targets: BTreeSet::new(),
        valid_until: at(u64::from(u32::MAX)),
    }
}

pub fn core_ia() -> IsdAsn {
    "1-ff00:0:110".parse().unwrap()
}

pub fn leaf_ia() -> IsdAsn {
    "1-ff00:0:111".parse().unwrap()
}

/// The AS between [`core_ia`] and [`leaf_ia`] on [`long_up_segment`].
pub fn middle_ia() -> IsdAsn {
    "1-ff00:0:112".parse().unwrap()
}

/// The core AS on the far side of the core segment.
pub fn other_core_ia() -> IsdAsn {
    "1-ff00:0:120".parse().unwrap()
}

/// The leaf AS below [`other_core_ia`], reachable from [`leaf_ia`] only over up, core and down.
pub fn other_leaf_ia() -> IsdAsn {
    "1-ff00:0:121".parse().unwrap()
}

pub fn wag(ia: IsdAsn) -> ScionSocketIpAddr {
    format!("[{ia},10.0.0.1]:443").parse().unwrap()
}

// ---------------------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------------------

/// The point in time `secs` seconds after the UNIX epoch, which is where the tests start.
pub fn at(secs: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
}

pub fn secs_since_epoch(time: SystemTime) -> u64 {
    time.duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// One AS an artificial segment traverses, and the interfaces it enters and leaves it on.
pub struct Hop {
    pub ia: IsdAsn,
    pub ingress: u16,
    pub egress: u16,
}

/// Builds a signed segment whose fingerprint is determined by `hops`, and whose expiry is
/// determined by `timestamp` and `expiration_units`.
///
/// The signatures and MACs are not verifiable; nothing in the control plane checks them.
pub fn segment(timestamp: u32, expiration_units: u8, hops: &[Hop]) -> SignedPathSegment {
    let as_entries = hops
        .iter()
        .enumerate()
        .map(|(i, hop)| {
            AsEntry {
                local: hop.ia,
                next: hops.get(i + 1).map_or(IsdAsn(0), |next| next.ia),
                mtu: 1500,
                hop_entry: HopEntry {
                    ingress_mtu: 1500,
                    hop_field: SegmentHopField {
                        expiration_units,
                        cons_ingress: hop.ingress,
                        cons_egress: hop.egress,
                        mac: HopFieldMac([0; 6]),
                    },
                },
                peer_entries: Vec::new(),
                extensions: Vec::new(),
                unsigned_extensions: Vec::new(),
            }
        })
        .collect();

    let key = p256::ecdsa::SigningKey::from_slice(&[0x42; 32]).unwrap();

    UnsignedPathSegment::new(timestamp, 42, as_entries)
        .try_into_signed_segment(|_| Some((key.clone(), None)), timestamp)
        .expect("test segment can be signed")
}

/// An up segment from the core AS down to the leaf AS, i.e. a path from leaf to core.
pub fn up_segment(timestamp: u32) -> SignedPathSegment {
    segment(
        timestamp,
        u8::MAX,
        &[
            Hop {
                ia: core_ia(),
                ingress: 0,
                egress: UP_IFS.0,
            },
            Hop {
                ia: leaf_ia(),
                ingress: UP_IFS.1,
                egress: 0,
            },
        ],
    )
}

/// The up segment of [`up_segment`], but with hop fields that live `expiration_units` + 1 units
/// of [`sciparse::dataplane_path::standard::types::EXP_TIME_UNIT`] instead of the maximum.
pub fn short_lived_up_segment(timestamp: u32, expiration_units: u8) -> SignedPathSegment {
    segment(
        timestamp,
        expiration_units,
        &[
            Hop {
                ia: core_ia(),
                ingress: 0,
                egress: UP_IFS.0,
            },
            Hop {
                ia: leaf_ia(),
                ingress: UP_IFS.1,
                egress: 0,
            },
        ],
    )
}

/// A second up segment, over different interfaces, so it has a different fingerprint.
pub fn other_up_segment(timestamp: u32) -> SignedPathSegment {
    segment(
        timestamp,
        u8::MAX,
        &[
            Hop {
                ia: core_ia(),
                ingress: 0,
                egress: UP_IFS.0 + 10,
            },
            Hop {
                ia: leaf_ia(),
                ingress: UP_IFS.1 + 10,
                egress: 0,
            },
        ],
    )
}

/// The interfaces of [`long_up_segment`], as (core egress, middle ingress, middle egress, leaf
/// ingress).
pub const LONG_UP_IFS: (u16, u16, u16, u16) = (7, 8, 9, 10);

/// An up segment from [`core_ia`] over [`middle_ia`] to [`leaf_ia`], one hop longer than
/// [`up_segment`].
pub fn long_up_segment(timestamp: u32) -> SignedPathSegment {
    segment(
        timestamp,
        u8::MAX,
        &[
            Hop {
                ia: core_ia(),
                ingress: 0,
                egress: LONG_UP_IFS.0,
            },
            Hop {
                ia: middle_ia(),
                ingress: LONG_UP_IFS.1,
                egress: LONG_UP_IFS.2,
            },
            Hop {
                ia: leaf_ia(),
                ingress: LONG_UP_IFS.3,
                egress: 0,
            },
        ],
    )
}

/// A send error on the first hop that leaves `isd_asn` on `interface`: a `FirstHop` target with
/// the penalty -0.4.
pub fn first_hop_issue(isd_asn: IsdAsn, interface: u16) -> IssueKind {
    let err = SendError::first_hop_unreachable(isd_asn, interface, None, "unreachable");

    IssueKind::Socket { err }
}

/// An SCMP interface down for `interface` of `isd_asn`: an `Interface` target with the penalty
/// -1.0.
pub fn interface_down_issue(isd_asn: IsdAsn, interface: u16) -> IssueKind {
    let error = ScmpExternalInterfaceDown::new(isd_asn, interface, Vec::new()).into();

    IssueKind::Scmp {
        src_ia: isd_asn,
        error,
    }
}

/// The `n`th up segment of an open ended family, each with its own fingerprint.
///
/// No member of the family collides with the named segments above.
pub fn nth_up_segment(n: u16) -> SignedPathSegment {
    segment(
        0,
        u8::MAX,
        &[
            Hop {
                ia: core_ia(),
                ingress: 0,
                egress: UP_IFS.0 + 100 + n,
            },
            Hop {
                ia: leaf_ia(),
                ingress: UP_IFS.1 + 100 + n,
                egress: 0,
            },
        ],
    )
}

/// A core segment between the two core ASes, the middle of the up-core-down path.
pub fn core_segment(timestamp: u32) -> SignedPathSegment {
    segment(
        timestamp,
        u8::MAX,
        &[
            Hop {
                ia: other_core_ia(),
                ingress: 0,
                egress: CORE_IFS.0,
            },
            Hop {
                ia: core_ia(),
                ingress: CORE_IFS.1,
                egress: 0,
            },
        ],
    )
}

/// A down segment from the far core AS to the far leaf AS, the end of the up-core-down path.
pub fn down_segment(timestamp: u32) -> SignedPathSegment {
    segment(
        timestamp,
        u8::MAX,
        &[
            Hop {
                ia: other_core_ia(),
                ingress: 0,
                egress: DOWN_IFS.0,
            },
            Hop {
                ia: other_leaf_ia(),
                ingress: DOWN_IFS.1,
                egress: 0,
            },
        ],
    )
}

/// A [`SegmentsDiscovery`] returning whatever it was last told to return.
pub struct MockFetcher {
    segments: Mutex<Segments>,
    calls: AtomicUsize,
    /// While set, every fetch fails instead of returning `segments`.
    failing: AtomicBool,
}

impl MockFetcher {
    pub fn new(segments: Segments) -> Arc<Self> {
        Arc::new(Self {
            segments: Mutex::new(segments),
            calls: AtomicUsize::new(0),
            failing: AtomicBool::new(false),
        })
    }

    pub fn empty() -> Arc<Self> {
        Self::new(Segments::default())
    }

    pub fn with_up_segments(segments: Vec<SignedPathSegment>) -> Arc<Self> {
        Self::new(Segments {
            up_segments: segments,
            ..Segments::default()
        })
    }

    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::Relaxed)
    }

    /// Changes what the next fetch returns.
    pub fn set_segments(&self, segments: Segments) {
        *self.segments.lock().unwrap() = segments;
    }

    /// Makes every fetch fail, or stops doing so.
    pub fn set_failing(&self, failing: bool) {
        self.failing.store(failing, Ordering::Relaxed);
    }
}

#[async_trait::async_trait]
impl endhost_api_models::SegmentsDiscovery for MockFetcher {
    async fn list_segments(
        &self,
        _src: IsdAsn,
        _dst: IsdAsn,
        _page_size: i32,
        _page_token: String,
    ) -> Result<SegmentsPage, SegmentsError> {
        self.calls.fetch_add(1, Ordering::Relaxed);

        if self.failing.load(Ordering::Relaxed) {
            return Err(SegmentsError::InternalError(
                "fetching is set to fail".into(),
            ));
        }

        Ok(SegmentsPage {
            segments: self.segments.lock().unwrap().clone(),
            next_page_token: String::new(),
        })
    }
}

/// Longest the [`Fixture`]'s [`SegmentManager`] leaves a pair unfetched.
pub const MAX_FETCH_INTERVAL: Duration = Duration::from_secs(3600);
/// Shortest the [`Fixture`]'s [`SegmentManager`] waits between two fetches of one pair.
pub const MIN_FETCH_INTERVAL: Duration = Duration::from_secs(10);
/// How long an unheld pair survives without being used in the [`Fixture`].
pub const IDLE_EVICTION_TIME: Duration = Duration::from_secs(60);
/// Least a segment must have left to be kept by the [`Fixture`]'s [`SegmentManager`].
pub const MIN_SEGMENT_LIFETIME: Duration = Duration::from_secs(60);
/// How long before a segment expires the [`Fixture`] wants its replacement fetched.
pub const SEGMENT_LIFETIME_BUFFER: Duration = Duration::from_secs(300);

pub struct Fixture {
    pub grant: GrantManager,
    pub fetcher: Arc<MockFetcher>,
    pub segments: SegmentManager,
    pub issues: IssueManager,
    pub paths: PathManager,
}

impl Fixture {
    /// Builds the primitives with generous timeouts, so nothing expires unless a test hands one
    /// of them a later point in time.
    pub fn new(fetcher: Arc<MockFetcher>, grant_duration: Duration) -> Self {
        Self::with_grant_config(
            fetcher,
            GrantManagerConfig {
                grant_duration,
                ..Self::grant_config_defaults()
            },
        )
    }

    /// The [`GrantManagerConfig`] a [`Fixture`] uses.
    pub fn grant_config_defaults() -> GrantManagerConfig {
        GrantManagerConfig {
            // The clean interval bounds only matter for `GrantManager::run`, which the tests drive
            // by calling `clean` directly.
            min_clean_interval: Duration::from_millis(30),
            max_clean_interval: Duration::from_secs(120),
            ..GrantManagerConfig::default()
        }
    }

    /// Builds the primitives with a [`GrantManager`] configured by hand.
    pub fn with_grant_config(fetcher: Arc<MockFetcher>, grant_config: GrantManagerConfig) -> Self {
        let grant = GrantManager::new(grant_config).expect("a valid GrantManagerConfig");
        let segments = SegmentManager::new(
            SegmentManagerConfig {
                minimum_segment_fetch_interval: MIN_FETCH_INTERVAL,
                maximum_segment_fetch_interval: MAX_FETCH_INTERVAL,
                idle_eviction_time: IDLE_EVICTION_TIME,
                min_segment_lifetime: MIN_SEGMENT_LIFETIME,
                segment_lifetime_buffer: SEGMENT_LIFETIME_BUFFER,
            },
            Box::new(fetcher.clone()),
        )
        .expect("a valid SegmentManagerConfig");
        let issues = IssueManager::new();
        let paths = PathManager::new(segments.clone(), grant.clone(), issues.clone());

        Self {
            grant,
            fetcher,
            segments,
            issues,
            paths,
        }
    }

    /// Grants `segments` to the test client for the test SNI, as up segments.
    pub fn grant_non_core(&self, segments: Vec<SignedPathSegment>, now: SystemTime) {
        self.grant_non_core_to(client_ip(), segments, now);
    }

    /// Grants `ip` access to `dst`, without any private segments.
    pub fn grant_target(&self, ip: IpAddr, dst: CustomerDomainRef<'_>, now: SystemTime) {
        self.grant_for(ip, dst, AuthSegments::default(), now);
    }

    /// Grants `segments` to `ip` for the test SNI, as up segments.
    pub fn grant_non_core_to(&self, ip: IpAddr, segments: Vec<SignedPathSegment>, now: SystemTime) {
        self.grant_for(
            ip,
            sni().customer_domain(),
            AuthSegments {
                up_segments: segments,
                ..AuthSegments::default()
            },
            now,
        );
    }

    /// Grants `ip` access to `dst` over `segments`, sponsored by [`sponsor`].
    ///
    /// Panics if the grant does not fit.
    pub fn grant_for(
        &self,
        ip: IpAddr,
        dst: CustomerDomainRef<'_>,
        segments: AuthSegments,
        now: SystemTime,
    ) {
        self.grant
            .authorize(
                ip,
                &sponsor(),
                BTreeMap::from([(dst.into(), segments)]),
                now,
            )
            .expect("the grant fits");
    }
}

pub fn granted_id(segment: &SignedPathSegment) -> GrantedSegmentId {
    GrantedSegmentId::NonCore(segment.fingerprint())
}

pub fn granted_core_id(segment: &SignedPathSegment) -> GrantedSegmentId {
    GrantedSegmentId::Core(segment.fingerprint())
}

pub fn store_id(segment: &SignedPathSegment) -> SegmentStoreId {
    non_core_store_id(segment, leaf_ia(), core_ia())
}

/// The id an up or down segment fetched for the (`src`, `dst`) pair is stored under.
pub fn non_core_store_id(segment: &SignedPathSegment, src: IsdAsn, dst: IsdAsn) -> SegmentStoreId {
    SegmentStoreId::NonCore {
        src,
        dst,
        fp: segment.fingerprint(),
    }
}

/// The id a core segment fetched for the (`src`, `dst`) pair is stored under.
pub fn core_store_id(segment: &SignedPathSegment, src: IsdAsn, dst: IsdAsn) -> SegmentStoreId {
    SegmentStoreId::Core {
        src,
        dst,
        fp: segment.fingerprint(),
    }
}
