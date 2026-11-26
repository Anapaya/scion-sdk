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

//! Exponential decay of a value over time.

use std::time::Duration;

/// The time in which a decaying value halves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HalfLife(Duration);

impl HalfLife {
    /// Creates a half-life of `duration`.
    pub const fn new(duration: Duration) -> Self {
        Self(duration)
    }

    /// Returns `value` after it decayed for `elapsed`: `value * 2^(-elapsed / half_life)`.
    ///
    /// With a half-life of zero, `decay` returns 0.0.
    pub fn decay(self, value: f32, elapsed: Duration) -> f32 {
        if value == 0.0 {
            return 0.0;
        }

        let half_life_secs = self.0.as_secs_f32();
        let elapsed_secs = elapsed.as_secs_f32();

        // A half-life of zero decays the value at once.
        if half_life_secs <= 0.0 {
            return 0.0;
        }

        // Decay by 2^(-elapsed / half_life).
        let decay_factor = 2f32.powf(-elapsed_secs / half_life_secs);
        value * decay_factor
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    mod decay {
        use super::*;

        #[test]
        fn should_halve_the_value_once_per_half_life() {
            // (label, half-life in s, value, elapsed in s, expected)
            let cases = [
                ("no time", 30, -1.0, 0, -1.0),
                ("one half-life", 30, -1.0, 30, -0.5),
                ("two half-lives", 30, -1.0, 60, -0.25),
                ("zero value", 30, 0.0, 30, 0.0),
                ("zero half-life", 0, -1.0, 0, 0.0),
            ];

            for (label, half_life, value, elapsed, expected) in cases {
                let half_life = HalfLife::new(Duration::from_secs(half_life));

                let decayed = half_life.decay(value, Duration::from_secs(elapsed));

                assert!((decayed - expected).abs() < 1e-6, "{label}: {decayed}");
            }
        }
    }
}
