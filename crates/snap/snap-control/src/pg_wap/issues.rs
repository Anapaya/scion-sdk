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

//! The path issues of the WAP control plane.

use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};

use scc::{HashCache, hash_cache::Entry};
use scion_path_selection::issues::{IssueKind, IssueMarker, IssueMarkerTarget};
use sciparse::{identifier::isd_asn::IsdAsn, path::ScionPath};
use tokio::sync::broadcast;

/// Holds the issue markers of the paths of the WAP control plane, and announces each new one.
///
/// Cheap to clone; all clones share the same state.
///
/// The manager uses the wall clock.
///
/// If the clock steps back, a known marker keeps its full penalty until the clock catches up. Until
/// then, the manager drops each new report of the marker as a repeat.
#[derive(Clone)]
pub struct IssueManager(Arc<IssueManagerInner>);

impl IssueManager {
    /// Reports of one issue within this window count as one report.
    const DEDUP_WINDOW: Duration = Duration::from_secs(10);
    /// The maintenance loop evicts a marker once its decayed penalty reaches this value.
    const EVICTION_PENALTY: f32 = -0.01;
    /// The most markers that the manager holds, at ~72 bytes per entry.
    const MAX_MARKERS: usize = 1024;
    /// The time between two runs of the maintenance loop.
    const MAINTENANCE_INTERVAL: Duration = Duration::from_secs(10);
    /// The number of new markers that a slow subscriber can fall behind.
    const SUBSCRIBER_BACKLOG: usize = 64;

    /// Creates an issue manager without markers.
    pub fn new() -> Self {
        let (new_markers, _) = broadcast::channel(Self::SUBSCRIBER_BACKLOG);
        let inner = IssueManagerInner {
            markers: HashCache::with_capacity(Self::MAX_MARKERS, Self::MAX_MARKERS),
            new_markers,
        };

        Self(Arc::new(inner))
    }

    /// Runs the maintenance loop, which evicts the decayed markers.
    ///
    /// Never returns.
    pub async fn run(&self) {
        loop {
            self.maintain(SystemTime::now());
            tokio::time::sleep(Self::MAINTENANCE_INTERVAL).await;
        }
    }

    /// Evicts the markers whose decayed penalty reached the eviction penalty at `now`.
    pub fn maintain(&self, now: SystemTime) {
        self.0
            .markers
            .retain_sync(|_, marker| marker.decayed_penalty(now).value() < Self::EVICTION_PENALTY);
    }

    /// Records an issue at `now`, and announces its marker.
    ///
    /// The manager drops three kinds of issues:
    ///
    /// - an issue without a target,
    /// - an issue on a destination network,
    /// - a report of a known issue within `DEDUP_WINDOW` after the known marker, or before it.
    pub fn report(&self, issue: &IssueKind, now: SystemTime) {
        if let Some(marker) = IssueMarker::from_issue(issue, now) {
            self.report_marker(issue, marker);
        }
    }

    /// Records `marker`, the marker of `issue` from [`IssueMarker::from_issue`], and announces
    /// it.
    ///
    /// Use it in place of [`report`](Self::report) if the caller already built the marker. The
    /// manager drops the same issues as `report` does.
    pub fn report_marker(&self, issue: &IssueKind, marker: IssueMarker) {
        let now = marker.timestamp;

        // Drop a destination network issue, because it would penalize the paths to every host in
        // the AS.
        if matches!(marker.target, IssueMarkerTarget::DestinationNetwork { .. }) {
            return;
        }

        // Store the marker, unless a report of the same issue came in shortly before.
        let id = issue.dedup_id(&marker);
        match self.0.markers.entry_sync(id) {
            Entry::Occupied(mut known) => {
                // A `now` before the known marker counts as a repeat, because two callers can take
                // their time in one order and reach the cache in the other.
                let repeated = now
                    .duration_since(known.get().timestamp)
                    .ok()
                    .is_none_or(|age| age < Self::DEDUP_WINDOW);
                if repeated {
                    return;
                }

                known.put(marker.clone());
            }
            Entry::Vacant(vacant) => {
                vacant.put_entry(marker.clone());
            }
        }

        // A send fails only if nobody subscribes, and then nobody needs the marker.
        let _ = self.0.new_markers.send(marker);
    }

    /// Returns the sum of the decayed penalties of the markers that match `path`, 0.0 or less.
    ///
    /// The sum has no lower limit, so a path with several issues ranks below a path with one.
    pub fn penalty(&self, path: &ScionPath, now: SystemTime) -> f32 {
        self.penalties(path.src_ia(), path.dst_ia())
            .penalty(path, now)
    }

    /// Returns a copy of the stored markers that can apply to a path from `src` to `dst`.
    ///
    /// Use it to rank many paths between one pair, because it reads the stored markers only once.
    pub fn penalties(&self, src: IsdAsn, dst: IsdAsn) -> PathPenalties {
        let mut markers = Vec::new();
        self.0.markers.iter_sync(|_, marker| {
            if marker.target.applies_to_path(src, dst) {
                markers.push(marker.clone());
            }

            true
        });

        PathPenalties { markers }
    }

    /// Returns the stored markers that match `path`.
    pub fn matching_markers(&self, path: &ScionPath) -> Vec<IssueMarker> {
        let fingerprint = path.fingerprint();

        // Collect the matching markers.
        let mut matching = Vec::new();
        self.0.markers.iter_sync(|_, marker| {
            if marker.target.matches_path(path, &fingerprint) {
                matching.push(marker.clone());
            }

            true
        });

        matching
    }

    /// Returns a receiver of each marker that the manager stores from now on.
    pub fn subscribe(&self) -> broadcast::Receiver<IssueMarker> {
        self.0.new_markers.subscribe()
    }
}

impl Default for IssueManager {
    fn default() -> Self {
        Self::new()
    }
}

/// The markers that can apply to the paths between one (src, dst) pair, from
/// [`IssueManager::penalties`].
///
/// Later reports do not change it.
pub struct PathPenalties {
    markers: Vec<IssueMarker>,
}

impl PathPenalties {
    /// Returns the sum of the decayed penalties of the markers that match `path`, 0.0 or less.
    ///
    /// The sum has no lower limit, so a path with several issues ranks below a path with one.
    pub fn penalty(&self, path: &ScionPath, now: SystemTime) -> f32 {
        if self.markers.is_empty() {
            return 0.0;
        }

        let fingerprint = path.fingerprint();
        self.markers
            .iter()
            .filter(|marker| marker.target.matches_path(path, &fingerprint))
            .map(|marker| marker.decayed_penalty(now).value())
            .sum()
    }
}

/// The state shared by all clones of an [`IssueManager`].
struct IssueManagerInner {
    /// The markers by their deduplication id.
    ///
    /// The cache keeps one list of the least recently used markers per bucket, so it can evict a
    /// marker before it holds `MAX_MARKERS` markers.
    ///
    /// If a bucket is full, a new marker evicts the least recently used marker of that bucket.
    markers: HashCache<u64, IssueMarker>,
    new_markers: broadcast::Sender<IssueMarker>,
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use scion_path_selection::issues::{IssueKind, IssueMarkerTarget};
    use sciparse::{
        address::ip_addr::ScionIpAddr,
        core::encode::WireEncode,
        path::ScionPath,
        payload::scmp::{
            model::{ScmpDestinationUnreachable, ScmpPacketTooBig},
            types::ScmpDestinationUnreachableCode,
        },
        util::test_builder::TestPathBuilder,
    };

    use super::IssueManager;
    use crate::pg_wap::test_util::{
        Fixture, MockFetcher, UP_IFS, at, client_ip, core_ia, first_hop_issue,
        interface_down_issue, leaf_ia, other_leaf_ia, sni, up_segment,
    };

    /// The egress interface of [`leaf_ia`] on [`leaf_to_core_path`].
    const LEAF_EGRESS: u16 = UP_IFS.1;

    mod report {
        use super::*;

        #[test]
        fn should_store_and_announce_the_marker_of_an_issue_with_a_target() {
            let manager = IssueManager::new();
            let mut announced = manager.subscribe();

            manager.report(&first_hop_issue(leaf_ia(), LEAF_EGRESS), at(0));

            let marker = announced.try_recv().expect("the marker is announced");
            assert_eq!(
                marker.target,
                IssueMarkerTarget::FirstHop {
                    isd_asn: leaf_ia(),
                    egress_interface: LEAF_EGRESS,
                }
            );
            assert_eq!(manager.0.markers.len(), 1);
        }

        #[test]
        fn should_drop_an_issue_without_a_target() {
            let manager = IssueManager::new();
            let mut announced = manager.subscribe();

            manager.report(&packet_too_big(), at(0));

            assert!(announced.try_recv().is_err());
            assert_eq!(manager.0.markers.len(), 0);
        }

        #[test]
        fn should_drop_an_issue_on_a_destination_network() {
            let manager = IssueManager::new();
            let mut announced = manager.subscribe();
            let issue = destination_unreachable();
            assert!(
                matches!(
                    issue.target_type(),
                    Some(IssueMarkerTarget::DestinationNetwork { .. })
                ),
                "the issue must target a destination network"
            );

            manager.report(&issue, at(0));

            assert!(announced.try_recv().is_err());
            assert_eq!(manager.0.markers.len(), 0);
        }
    }

    mod penalty {
        use super::*;

        #[tokio::test]
        async fn should_return_zero_for_a_path_that_no_marker_matches() {
            let manager = IssueManager::new();

            assert_eq!(manager.penalty(&leaf_to_core_path().await, at(0)), 0.0);
        }

        #[tokio::test]
        async fn should_sum_the_decayed_penalties_of_two_markers_that_match_the_path() {
            let manager = IssueManager::new();
            manager.report(&first_hop_issue(leaf_ia(), LEAF_EGRESS), at(0));
            manager.report(&interface_down_issue(leaf_ia(), LEAF_EGRESS), at(0));

            let penalty = manager.penalty(&leaf_to_core_path().await, at(0));

            assert_close(penalty, -1.4, "send error -0.4 plus interface down -1.0");
        }

        #[tokio::test]
        async fn should_ignore_a_marker_that_does_not_match_the_path() {
            let manager = IssueManager::new();
            manager.report(&first_hop_issue(other_leaf_ia(), LEAF_EGRESS), at(0));

            assert_eq!(manager.penalty(&leaf_to_core_path().await, at(0)), 0.0);
        }

        #[tokio::test]
        async fn should_return_half_the_penalty_after_one_half_life() {
            let manager = IssueManager::new();
            manager.report(&interface_down_issue(leaf_ia(), LEAF_EGRESS), at(0));

            let penalty = manager.penalty(&leaf_to_core_path().await, at(30));

            assert_close(penalty, -0.5, "interface down -1.0 after 30 s");
        }
    }

    mod matching_markers {
        use super::*;

        #[tokio::test]
        async fn should_return_the_markers_that_match_the_path_and_no_others() {
            let manager = IssueManager::new();
            manager.report(&first_hop_issue(leaf_ia(), LEAF_EGRESS), at(0));
            manager.report(&first_hop_issue(other_leaf_ia(), LEAF_EGRESS), at(0));

            let matching = manager.matching_markers(&leaf_to_core_path().await);

            let targets: Vec<_> = matching.iter().map(|marker| marker.target).collect();
            assert_eq!(
                targets,
                [IssueMarkerTarget::FirstHop {
                    isd_asn: leaf_ia(),
                    egress_interface: LEAF_EGRESS,
                }]
            );
        }
    }

    mod maintain {
        use super::*;

        #[test]
        fn should_evict_a_marker_whose_decayed_penalty_reached_the_eviction_penalty() {
            let manager = IssueManager::new();
            manager.report(&interface_down_issue(leaf_ia(), LEAF_EGRESS), at(0));

            // -1.0 halves ten times in 300 s, to about -0.001.
            manager.maintain(at(300));

            assert_eq!(manager.0.markers.len(), 0);
        }

        #[test]
        fn should_keep_a_marker_whose_penalty_has_not_decayed_that_far() {
            let manager = IssueManager::new();
            manager.report(&interface_down_issue(leaf_ia(), LEAF_EGRESS), at(0));

            manager.maintain(at(30));

            assert_eq!(manager.0.markers.len(), 1);
        }
    }

    mod subscribe {
        use super::*;

        #[test]
        fn should_announce_only_the_markers_stored_after_the_call() {
            let manager = IssueManager::new();
            manager.report(&first_hop_issue(leaf_ia(), 1), at(0));

            let mut announced = manager.subscribe();
            manager.report(&first_hop_issue(leaf_ia(), 2), at(0));

            let marker = announced.try_recv().expect("the later marker is announced");
            assert_eq!(
                marker.target,
                IssueMarkerTarget::FirstHop {
                    isd_asn: leaf_ia(),
                    egress_interface: 2,
                }
            );
            assert!(announced.try_recv().is_err());
        }
    }

    mod deduplication {
        use super::*;

        #[test]
        fn should_drop_a_repeat_of_a_known_issue_within_the_dedup_window() {
            let manager = IssueManager::new();
            let mut announced = manager.subscribe();

            manager.report(&first_hop_issue(leaf_ia(), LEAF_EGRESS), at(0));
            manager.report(&first_hop_issue(leaf_ia(), LEAF_EGRESS), at(5));

            assert!(announced.try_recv().is_ok());
            assert!(
                announced.try_recv().is_err(),
                "a repeat after 5 s is dropped"
            );
        }

        #[test]
        fn should_drop_a_report_with_a_now_before_the_known_marker() {
            let manager = IssueManager::new();
            let mut announced = manager.subscribe();

            manager.report(&first_hop_issue(leaf_ia(), LEAF_EGRESS), at(1));
            manager.report(&first_hop_issue(leaf_ia(), LEAF_EGRESS), at(0));

            assert!(announced.try_recv().is_ok());
            assert!(
                announced.try_recv().is_err(),
                "a report 1 s before the known marker counts as a repeat"
            );
        }

        #[test]
        fn should_replace_the_marker_and_announce_it_again_after_the_dedup_window() {
            let manager = IssueManager::new();
            let mut announced = manager.subscribe();

            manager.report(&first_hop_issue(leaf_ia(), LEAF_EGRESS), at(0));
            manager.report(&first_hop_issue(leaf_ia(), LEAF_EGRESS), at(10));

            assert!(announced.try_recv().is_ok());
            let marker = announced
                .try_recv()
                .expect("the report after 10 s is announced");
            assert_eq!(marker.timestamp, at(10));
            assert_eq!(
                manager.0.markers.len(),
                1,
                "the new marker replaces the old one"
            );
        }
    }

    mod marker_cache {
        use super::*;

        #[test]
        fn should_keep_256_markers_of_different_issues() {
            let manager = IssueManager::new();

            for interface in 1..=256 {
                manager.report(&first_hop_issue(leaf_ia(), interface), at(0));
            }

            assert_eq!(manager.0.markers.len(), 256);
        }

        #[test]
        fn should_hold_at_most_max_markers_markers() {
            let manager = IssueManager::new();

            for interface in 1..=2 * IssueManager::MAX_MARKERS as u16 {
                manager.report(&first_hop_issue(leaf_ia(), interface), at(0));
            }

            assert!(manager.0.markers.len() <= IssueManager::MAX_MARKERS);
        }
    }

    /// An SCMP packet too big, which has no target.
    fn packet_too_big() -> IssueKind {
        IssueKind::Scmp {
            src_ia: leaf_ia(),
            error: ScmpPacketTooBig::new(1280, Vec::new()).into(),
        }
    }

    /// An SCMP destination unreachable for a host in [`core_ia`]: a `DestinationNetwork` target.
    fn destination_unreachable() -> IssueKind {
        let src = ScionIpAddr::new(leaf_ia(), [192, 0, 2, 1].into());
        let dst = ScionIpAddr::new(core_ia(), [198, 51, 100, 1].into());
        let offending = TestPathBuilder::new(src.into(), dst.into())
            .up()
            .add_hop(0, LEAF_EGRESS)
            .add_hop(UP_IFS.0, 0)
            .build(77)
            .scion_packet_udp(b"payload", 4242, 53)
            .try_encode_to_vec()
            .expect("an encodable packet");
        let error = ScmpDestinationUnreachable::new(
            ScmpDestinationUnreachableCode::NoRouteToDestination,
            offending,
        )
        .into();

        IssueKind::Scmp {
            src_ia: core_ia(),
            error,
        }
    }

    /// The path from [`leaf_ia`] to [`core_ia`] over [`up_segment`], which leaves the leaf on
    /// [`LEAF_EGRESS`].
    async fn leaf_to_core_path() -> ScionPath {
        let fixture = Fixture::new(MockFetcher::empty(), Duration::from_secs(100));
        fixture.grant_non_core(vec![up_segment(0)], at(0));
        let used = fixture
            .paths
            .best_path(client_ip(), &sni(), leaf_ia(), core_ia(), at(0))
            .await
            .expect("path combination succeeds")
            .expect("the granted segment yields a path");

        used.path
    }

    fn assert_close(actual: f32, expected: f32, label: &str) {
        assert!(
            (actual - expected).abs() < 0.001,
            "{label}: expected {expected}, got {actual}"
        );
    }
}
