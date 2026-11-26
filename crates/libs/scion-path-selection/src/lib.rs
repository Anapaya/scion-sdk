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

//! Building blocks for a path manager that selects SCION paths.
//!
//! The crate holds path issues and path scoring. A path manager can use each of them alone.
//!
//! # Path issues
//!
//! A path issue is an error on a path, such as an SCMP error or a failed send. Use issues to find
//! the paths that an error affects, and to rank them lower for a while.
//!
//! Main types:
//!
//! - [`IssueKind`]: the error.
//! - [`IssueMarkerTarget`]: the part of the network that the error affects.
//! - [`IssueMarker`]: a target with the time and the penalty of the issue.
//!
//! Details: [`issues`].
//!
//! ```
//! # use std::time::SystemTime;
//! # use scion_path_selection::issues::{IssueKind, IssueMarker, SendError};
//! # use sciparse::{identifier::isd_asn::IsdAsn, path::ScionPath};
//! # fn penalty(path: &ScionPath, src: IsdAsn) {
//! let err = SendError::first_hop_unreachable(src, 1, None, "next hop unreachable");
//! let issue = IssueKind::Socket { err };
//! let Some(marker) = IssueMarker::from_issue(&issue, SystemTime::now()) else {
//!     return; // The issue affects no path.
//! };
//!
//! if marker.target.matches_path(path, &path.fingerprint()) {
//!     let penalty = marker.decayed_penalty(SystemTime::now());
//! }
//! # }
//! ```
//!
//! # Path scoring
//!
//! A scorer scores one metric of a path, such as its length. Use scorers to rank paths by several
//! metrics with weights.
//!
//! Main types:
//!
//! - [`PathScoring`]: the trait of a scorer, generic over the path type of the path manager.
//! - [`Score`]: the score of one metric, from -1.0 to 1.0.
//!
//! Details: [`scoring`].
//!
//! ```
//! # use std::time::SystemTime;
//! # use scion_path_selection::{score::Score, scoring::PathScoring};
//! # use sciparse::{dataplane_path::view::ScionDpPathView, path::ScionPath};
//! struct HopCountScorer;
//!
//! impl PathScoring<ScionPath> for HopCountScorer {
//!     fn metric_name(&self) -> &'static str {
//!         "Hop count"
//!     }
//!
//!     fn score(&self, path: &ScionPath, _now: SystemTime) -> Score {
//!         let hops = match path.dp_path() {
//!             ScionDpPathView::Standard(path) => path.hop_field_count(),
//!             _ => 0,
//!         };
//!
//!         Score::new_clamped(1.0 - f32::from(hops) * 0.02)
//!     }
//! }
//! ```
//!
//! [`IssueKind`]: issues::IssueKind
//! [`IssueMarker`]: issues::IssueMarker
//! [`IssueMarkerTarget`]: issues::IssueMarkerTarget
//! [`PathScoring`]: scoring::PathScoring
//! [`Score`]: score::Score

pub mod half_life;
pub mod issues;
pub mod score;
pub mod scoring;
