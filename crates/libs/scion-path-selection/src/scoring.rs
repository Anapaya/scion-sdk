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

//! Path scoring.

use std::time::SystemTime;

use crate::score::Score;

/// Scores one metric of a path, as a [`Score`].
///
/// `C` is the context: the path that a caller scores, with the state of the caller.
pub trait PathScoring<C: ?Sized>: 'static + Send + Sync {
    /// Returns the name of the metric.
    ///
    /// Debug output of the path scores shows the name.
    fn metric_name(&self) -> &'static str;

    /// Returns the score of `path` at the time `now`.
    ///
    /// A time-dependent metric, such as a penalty that fades, reads `now`.
    fn score(&self, path: &C, now: SystemTime) -> Score;
}
