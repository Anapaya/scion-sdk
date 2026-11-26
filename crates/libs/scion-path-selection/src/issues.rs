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

//! Path issues and their penalties.
//!
//! Each type covers one part of an issue:
//!
//! - [`IssueKind`] is the error that a SCION stack receives or a send returns, for example an SCMP
//!   error or a [`SendError`].
//! - [`IssueMarkerTarget`] is the part of the network that the problem affects: one path, or an
//!   interface or a hop that many paths cross.
//! - [`IssueMarker`] holds a target, the time of the issue, and a penalty.
//!
//! A path manager turns each issue into a marker with [`IssueMarker::from_issue`]. It checks its
//! paths against the target with [`IssueMarkerTarget::matches_path`].
//!
//! The path manager lowers the score of each matching path by the penalty of the marker.
//!
//! [`IssueMarker::decayed_penalty`] returns the penalty at a later time, for example for a path
//! that the path manager fetches after the issue. The penalty halves every 30 seconds.

use std::{
    borrow::Cow,
    fmt::Display,
    hash::{DefaultHasher, Hash, Hasher},
    net,
    time::{Duration, SystemTime},
};

use sciparse::{
    address::host_addr::ScionHostAddr,
    core::view::View,
    dataplane_path::view::ScionDpPathViewExt,
    identifier::isd_asn::IsdAsn,
    packet::view::ScionRawPacketView,
    path::{ScionPath, fingerprint::data_plane::DpPathFingerprint},
    payload::scmp::{
        model::ScmpErrorMessage,
        types::{
            ScmpDestinationUnreachableCode,
            ScmpParameterProblemCode::{
                UnknownHopFieldConsEgressInterface, UnknownHopFieldConsIngressInterface,
            },
        },
    },
};

use crate::{half_life::HalfLife, score::Score};

/// A path issue with its target, its time, and its penalty.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct IssueMarker {
    /// The paths or hops that the issue affects.
    pub target: IssueMarkerTarget,
    /// The time of the issue.
    pub timestamp: SystemTime,
    /// The penalty at `timestamp`, before any decay.
    pub penalty: Score,
}

impl IssueMarker {
    const HALF_LIFE: HalfLife = HalfLife::new(Duration::from_secs(30));

    /// Creates a marker of `target` at `timestamp` with `penalty`.
    pub fn new(target: IssueMarkerTarget, timestamp: SystemTime, penalty: Score) -> Self {
        Self {
            target,
            timestamp,
            penalty,
        }
    }

    /// Creates the marker of an issue at `timestamp`.
    ///
    /// Returns `None` if the issue has no target.
    pub fn from_issue(issue: &IssueKind, timestamp: SystemTime) -> Option<Self> {
        let target = issue.target_type()?;
        let marker = Self {
            target,
            timestamp,
            penalty: issue.penalty(),
        };

        Some(marker)
    }

    /// Returns the decayed penalty score of the issue.
    pub fn decayed_penalty(&self, now: SystemTime) -> Score {
        let elapsed = now
            .duration_since(self.timestamp)
            .unwrap_or(Duration::from_secs(0));

        let decayed = Self::HALF_LIFE.decay(self.penalty.value(), elapsed);

        Score::new_clamped(decayed)
    }
}

/// The part of the network that an issue affects.
// Not `#[non_exhaustive]`: a new variant must break every match, so that each path manager decides
// how to handle it.
#[derive(Debug, Hash, Eq, PartialEq, Clone, Copy)]
pub enum IssueMarkerTarget {
    /// The one path with this fingerprint.
    ///
    /// No issue source in this crate produces this target yet.
    FullPath {
        /// The fingerprint of the affected path.
        fingerprint: DpPathFingerprint,
    },
    /// An interface of an AS, on every path that leaves the AS over it.
    Interface {
        /// The AS that owns the interface.
        isd_asn: IsdAsn,
        /// Optionally only applies when arriving on this ingress interface
        ingress_filter: Option<u16>,
        /// Applies when leaving on this egress interface
        egress_filter: u16,
    },
    /// The first hop of every path that leaves the source AS over the interface.
    FirstHop {
        /// The source AS of the path.
        isd_asn: IsdAsn,
        /// The egress interface of the first hop.
        egress_interface: u16,
    },
    /// The last hop of every path that enters the destination AS over the interface.
    ///
    /// No issue source in this crate produces this target yet.
    LastHop {
        /// The destination AS of the path.
        isd_asn: IsdAsn,
        /// The ingress interface of the last hop.
        ingress_interface: u16,
    },
    /// One host in the destination AS, on every path that enters the AS over the interface.
    ///
    /// [`matches_path`](Self::matches_path) does not use `dst_host`, so the target matches the
    /// paths to every host in the AS, as [`LastHop`](Self::LastHop) does. A path manager that
    /// does not select paths per host must drop or handle this target.
    DestinationNetwork {
        /// The destination AS of the path.
        isd_asn: IsdAsn,
        /// The ingress interface of the last hop.
        ingress_interface: u16,
        /// The host that the destination AS cannot reach.
        dst_host: ScionHostAddr,
    },
}

impl IssueMarkerTarget {
    /// Checks if the issue marker target matches the given path.
    ///
    /// If the path does not contain metadata, hop based targets cannot be matched.
    ///
    /// If it's possible to optimize path matching, use `matches_path_checked` instead.
    pub fn matches_path(&self, path: &ScionPath, fingerprint: &DpPathFingerprint) -> bool {
        self.matches_path_checked(path, fingerprint, |_, _| true)
    }

    /// Checks if the issue marker target matches the given path.
    ///
    /// `might_include_check` is a closure allowing optimizations to skip paths that definitely
    /// won't match, called before any detailed matching is done.
    ///
    /// If the path does not contain metadata, hop based targets cannot be matched.
    pub fn matches_path_checked<F>(
        &self,
        path: &ScionPath,
        fingerprint: &DpPathFingerprint,
        might_include_check: F,
    ) -> bool
    where
        F: Fn(&IssueMarkerTarget, &ScionPath) -> bool,
    {
        match self {
            // Check per fingerprint
            Self::FullPath {
                fingerprint: target_fingerprint,
            } => fingerprint == target_fingerprint,
            // Just need to check first interface
            Self::FirstHop {
                isd_asn,
                egress_interface,
            } => {
                path.first_egress_interface()
                    .is_some_and(|intf| intf.isd_asn == *isd_asn && intf.id == *egress_interface)
            }
            // Just need to check last interface
            Self::DestinationNetwork {
                isd_asn,
                ingress_interface,
                ..
            }
            | Self::LastHop {
                isd_asn,
                ingress_interface,
            } => {
                path.last_ingress_interface()
                    .is_some_and(|intf| intf.isd_asn == *isd_asn && intf.id == *ingress_interface)
            }
            // Check all interfaces for matching ingress/egress pair
            Self::Interface {
                isd_asn,
                egress_filter,
                ingress_filter,
            } => {
                // Quick check if path might include the targeted AS
                if !might_include_check(self, path) {
                    return false;
                }

                let interfaces = match path
                    .metadata()
                    .as_ref()
                    .and_then(|meta| meta.interfaces.as_ref())
                {
                    Some(interfaces) => interfaces,
                    None => return false, // No metadata, cannot match
                };

                // We start in the source AS, so first interface is always source egress
                if path.src_ia() == *isd_asn {
                    return match ingress_filter {
                        Some(_) => false, /* we are in src, but an ingress filter is set, */
                        // cannot match
                        None => {
                            interfaces
                                .first()
                                .is_some_and(|iface| &iface.interface.id == egress_filter)
                        }
                    };
                }

                let mut iter = interfaces.iter();

                // Check every ingress interface if it's in the target AS
                while let Some(interface) = iter.nth(1) {
                    if interface.interface.isd_asn != *isd_asn {
                        continue;
                    }

                    // Check ingress filter
                    if let Some(ingress) = ingress_filter
                        && interface.interface.id != *ingress
                    {
                        return false;
                    }

                    // Next interface is egress
                    return iter
                        .next()
                        .is_some_and(|egress| &egress.interface.id == egress_filter);
                }

                false
            }
        }
    }

    /// Returns whether the target can match more than one path.
    pub fn applies_to_multiple_paths(&self) -> bool {
        match self {
            IssueMarkerTarget::Interface { .. }
            | IssueMarkerTarget::FirstHop { .. }
            | IssueMarkerTarget::LastHop { .. }
            | IssueMarkerTarget::DestinationNetwork { .. } => true,
            IssueMarkerTarget::FullPath { .. } => false,
        }
    }

    /// Checks if the issue marker can apply to a path between the given src and dst ISD-ASNs.
    pub fn applies_to_path(&self, src: IsdAsn, dst: IsdAsn) -> bool {
        match self {
            // Applies to all src-dst pairs
            IssueMarkerTarget::FullPath { .. } | IssueMarkerTarget::Interface { .. } => true,
            // Applies to specific src
            IssueMarkerTarget::FirstHop { isd_asn, .. } => src == *isd_asn,
            // Applies to specific dst
            IssueMarkerTarget::LastHop { isd_asn, .. }
            | IssueMarkerTarget::DestinationNetwork { isd_asn, .. } => dst == *isd_asn,
        }
    }
}

/// An error that the stack receives or that a send returns, which can affect a path.
// Not `#[non_exhaustive]`, for the reason at `IssueMarkerTarget`.
#[derive(Debug, Clone)]
pub enum IssueKind {
    /// Path received SCMP error
    Scmp {
        /// The ISD-AS that reported the error.
        src_ia: IsdAsn,
        /// The SCMP error message.
        error: ScmpErrorMessage,
    },
    /// ICMP error
    // Placeholder variant. No issue source produces ICMP issues yet.
    // TODO: Add the details of the ICMP error.
    #[non_exhaustive]
    Icmp {/* icmp error details */},
    /// Socket error
    Socket {
        /// The classified send error.
        err: SendError,
    },
}
impl Display for IssueKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IssueKind::Scmp { src_ia, error } => write!(f, "SCMP Error from {src_ia}: {error:?}"),
            IssueKind::Icmp { .. } => write!(f, "ICMP Error"),
            IssueKind::Socket { err } => write!(f, "Socket Error: {err:?}"),
        }
    }
}
impl IssueKind {
    /// Returns a hash for deduplication of issues.
    ///
    /// If two issues have the same target and the same type and code of error, `dedup_id` returns
    /// the same hash for both. The target of `marker` holds the AS, the interface, and for
    /// `DestinationNetwork` the host.
    ///
    /// No other field counts, for example the reporting AS or the quoted packet.
    ///
    /// The hash holds only inside one process. Another process or another build of this crate
    /// returns a different hash for the same issue.
    pub fn dedup_id(&self, marker: &IssueMarker) -> u64 {
        let mut hasher = DefaultHasher::new();

        // Hash the target and the kind of issue.
        marker.target.hash(&mut hasher);
        std::mem::discriminant(self).hash(&mut hasher);

        // Add the type and the code of the error.
        match self {
            IssueKind::Scmp { error, .. } => {
                error.message_type().hash(&mut hasher);
                match error {
                    ScmpErrorMessage::DestinationUnreachable(message) => {
                        message.code.hash(&mut hasher);
                    }
                    ScmpErrorMessage::ParameterProblem(message) => {
                        message.code.hash(&mut hasher);
                    }
                    _ => {}
                }
            }
            IssueKind::Icmp { .. } => {}
            IssueKind::Socket { err } => std::mem::discriminant(err).hash(&mut hasher),
        }

        hasher.finish()
    }

    /// Returns the target type the issue applies to, if any.
    pub fn target_type(&self) -> Option<IssueMarkerTarget> {
        match self {
            IssueKind::Scmp { src_ia, error } => {
                match error {
                    ScmpErrorMessage::DestinationUnreachable(scmp_destination_unreachable) => {
                        // XXX(ake): Destination Unreachable depend on the destination host,
                        // thus they can't be applied globally
                        use sciparse::payload::scmp::types::ScmpDestinationUnreachableCode::{
                            AddressUnreachable, BeyondScopeOfSourceAddress,
                            CommunicationAdministrativelyDenied, NoRouteToDestination,
                            PortUnreachable, RejectRouteToDestination,
                            SourceAddressFailedIngressEgressPolicy, Unassigned,
                        };
                        match scmp_destination_unreachable.code {
                            NoRouteToDestination
                            | AddressUnreachable
                            | BeyondScopeOfSourceAddress
                            | CommunicationAdministrativelyDenied
                            | SourceAddressFailedIngressEgressPolicy
                            | RejectRouteToDestination => {
                                let offending = scmp_destination_unreachable.get_offending_packet();
                                let (pkt, _rest) =
                                    ScionRawPacketView::try_from_slice(offending).ok()?;
                                let dst = pkt.header().path().last_ingress_interface()?;
                                let dst_host =
                                    pkt.header().dst_host_addr().ok()?.scion_host_addr().ok()?;

                                Some(IssueMarkerTarget::DestinationNetwork {
                                    isd_asn: pkt.header().dst_ia(),
                                    ingress_interface: dst,
                                    dst_host,
                                })
                            }
                            // Filter out unspecific
                            Unassigned(_) | PortUnreachable => None,
                        }
                    }
                    ScmpErrorMessage::ExternalInterfaceDown(msg) => {
                        Some(IssueMarkerTarget::Interface {
                            isd_asn: msg.isd_asn,
                            ingress_filter: None,
                            egress_filter: msg.interface_id,
                        })
                    }
                    ScmpErrorMessage::InternalConnectivityDown(msg) => {
                        Some(IssueMarkerTarget::Interface {
                            isd_asn: msg.isd_asn,
                            ingress_filter: Some(msg.ingress_interface_id),
                            egress_filter: msg.egress_interface_id,
                        })
                    }
                    ScmpErrorMessage::PacketTooBig(_) => None,
                    ScmpErrorMessage::ParameterProblem(problem) => {
                        match problem.code {
                            // An AS that does not know the interface a hop field references cannot
                            // forward over it. Which hop field the report refers to is only
                            // unambiguous when the source AS reports it: then it is the first hop.
                            UnknownHopFieldConsIngressInterface
                            | UnknownHopFieldConsEgressInterface => {
                                let offending = problem.get_offending_packet();
                                let (pkt, _rest) =
                                    ScionRawPacketView::try_from_slice(offending).ok()?;
                                if pkt.header().src_ia() != *src_ia {
                                    return None;
                                }

                                Some(IssueMarkerTarget::FirstHop {
                                    isd_asn: *src_ia,
                                    egress_interface: pkt
                                        .header()
                                        .path()
                                        .first_egress_interface()?,
                                })
                            }
                            _ => None,
                        }
                    }
                    _ => None,
                }
            }
            IssueKind::Icmp { .. } => None,
            IssueKind::Socket { err } => {
                match err {
                    SendError::FirstHopUnreachable {
                        isd_asn,
                        interface_id,
                        ..
                    } => {
                        Some(IssueMarkerTarget::FirstHop {
                            isd_asn: *isd_asn,
                            egress_interface: *interface_id,
                        })
                    }
                }
            }
        }
    }

    /// Returns the penalty of the issue, a score of 0.0 or less.
    pub fn penalty(&self) -> Score {
        let magnitude = match self {
            IssueKind::Scmp { error, .. } => {
                match error {
                    // LINK FAILURES (Max penalty)
                    // Interface down means the link is physically/logically broken.
                    // With 30s half-life, it takes ~3 mins to recover to > -0.01
                    ScmpErrorMessage::ExternalInterfaceDown(_)
                    | ScmpErrorMessage::InternalConnectivityDown(_) => -1.0,

                    // ROUTING ISSUES (High)
                    // Dst AS can't route the packet internally
                    ScmpErrorMessage::DestinationUnreachable(err) => {
                        // XXX(ake): Destination Errors are not handled in the Path Manager
                        match err.code {
                            // Can't forward packet to dst ip
                            ScmpDestinationUnreachableCode::NoRouteToDestination
                            | ScmpDestinationUnreachableCode::AddressUnreachable => -0.8,
                            // Admin denied might be policy, treated as severe
                            ScmpDestinationUnreachableCode::CommunicationAdministrativelyDenied => {
                                -0.9
                            }

                            // Unreachable Port is beyond routing
                            ScmpDestinationUnreachableCode::PortUnreachable => 0.0,
                            _ => -0.5,
                        }
                    }
                    ScmpErrorMessage::ParameterProblem(problem) => {
                        match problem.code {
                            // An interface unknown to the reporting AS is as unusable as one that
                            // is down, and stays that way until that AS is reconfigured.
                            UnknownHopFieldConsIngressInterface
                            | UnknownHopFieldConsEgressInterface => -1.0,
                            // Irrelevant
                            _ => 0.0,
                        }
                    }

                    // Irrelevant
                    ScmpErrorMessage::PacketTooBig(_) => 0.0,
                    _ => 0.0,
                }
            }

            // SOCKET / TRANSIENT (Medium)
            // Often temporary congestion or local buffer issues.
            // Penalty: -0.4.
            // Recovers quickly (within ~45 seconds).
            IssueKind::Socket { err } => {
                match err {
                    SendError::FirstHopUnreachable { .. } => -0.4,
                }
            }

            // Unhandled as of now
            IssueKind::Icmp { .. } => 0.0,
        };

        Score::new_clamped(magnitude)
    }
}

/// A send error of a socket that can affect a path.
// Not `#[non_exhaustive]`, for the reason at `IssueMarkerTarget`.
#[derive(Debug, Clone)]
pub enum SendError {
    /// The underlay cannot reach the next hop of the first interface.
    ///
    /// `address` and `msg` are only for diagnostics. [`IssueKind::target_type`] and
    /// [`IssueKind::penalty`] do not read them.
    #[non_exhaustive]
    FirstHopUnreachable {
        /// The source AS of the path.
        isd_asn: IsdAsn,
        /// The egress interface of the first hop.
        interface_id: u16,
        /// The underlay address of the next hop, if known.
        address: Option<net::SocketAddr>,
        /// The error message of the underlay.
        msg: Cow<'static, str>,
    },
}

impl SendError {
    /// Creates a [`SendError::FirstHopUnreachable`].
    pub fn first_hop_unreachable(
        isd_asn: IsdAsn,
        interface_id: u16,
        address: Option<net::SocketAddr>,
        msg: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self::FirstHopUnreachable {
            isd_asn,
            interface_id,
            address,
            msg: msg.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use sciparse::{
        address::ip_addr::ScionIpAddr,
        core::encode::WireEncode,
        identifier::{asn::Asn, isd::Isd},
        payload::scmp::{model::ScmpParameterProblem, types::ScmpParameterProblemCode},
        util::test_builder::TestPathBuilder,
    };

    use super::*;

    const EGRESS_INTERFACE: u16 = 11;

    fn src_ia() -> IsdAsn {
        IsdAsn::new(Isd(1), Asn(10))
    }

    /// Quotes a packet that leaves [`src_ia`] on [`EGRESS_INTERFACE`] in a parameter problem.
    fn parameter_problem(code: ScmpParameterProblemCode) -> ScmpErrorMessage {
        let src = ScionIpAddr::new(src_ia(), [192, 0, 2, 1].into());
        let dst = ScionIpAddr::new(IsdAsn::new(Isd(1), Asn(20)), [198, 51, 100, 1].into());
        let offending = TestPathBuilder::new(src.into(), dst.into())
            .up()
            .add_hop(0, EGRESS_INTERFACE)
            .add_hop(12, 0)
            .build(77)
            .scion_packet_udp(b"payload", 4242, 53)
            .try_encode_to_vec()
            .expect("failed to encode packet");

        ScmpParameterProblem::new(code, 0, offending).into()
    }

    #[test]
    fn unknown_interface_reported_by_source_as_targets_the_first_hop() {
        for code in [
            ScmpParameterProblemCode::UnknownHopFieldConsIngressInterface,
            ScmpParameterProblemCode::UnknownHopFieldConsEgressInterface,
        ] {
            let issue = IssueKind::Scmp {
                src_ia: src_ia(),
                error: parameter_problem(code),
            };

            assert_eq!(
                issue.target_type(),
                Some(IssueMarkerTarget::FirstHop {
                    isd_asn: src_ia(),
                    egress_interface: EGRESS_INTERFACE,
                }),
                "{code:?} should penalize the first hop"
            );
            assert_eq!(issue.penalty(), Score::new_clamped(-1.0));
        }
    }

    #[test]
    fn unknown_interface_reported_by_another_as_is_ignored() {
        let issue = IssueKind::Scmp {
            src_ia: IsdAsn::new(Isd(1), Asn(20)),
            error: parameter_problem(ScmpParameterProblemCode::UnknownHopFieldConsIngressInterface),
        };

        assert_eq!(issue.target_type(), None);
    }

    #[test]
    fn unrelated_parameter_problem_is_ignored() {
        let issue = IssueKind::Scmp {
            src_ia: src_ia(),
            error: parameter_problem(ScmpParameterProblemCode::InvalidPath),
        };

        assert_eq!(issue.target_type(), None);
        assert_eq!(issue.penalty(), Score::new_clamped(0.0));
    }

    mod dedup_id {
        use sciparse::payload::scmp::model::ScmpExternalInterfaceDown;

        use super::*;

        #[test]
        fn should_return_one_id_for_scmp_errors_that_differ_only_in_sender_and_quoted_packet() {
            let first = interface_down(src_ia(), EGRESS_INTERFACE, vec![1, 2, 3]);
            let second = interface_down(IsdAsn::new(Isd(1), Asn(20)), EGRESS_INTERFACE, vec![4, 5]);

            assert_eq!(id(&first), id(&second));
        }

        #[test]
        fn should_return_different_ids_for_scmp_errors_on_one_target_with_different_codes() {
            let ingress = IssueKind::Scmp {
                src_ia: src_ia(),
                error: parameter_problem(
                    ScmpParameterProblemCode::UnknownHopFieldConsIngressInterface,
                ),
            };
            let egress = IssueKind::Scmp {
                src_ia: src_ia(),
                error: parameter_problem(
                    ScmpParameterProblemCode::UnknownHopFieldConsEgressInterface,
                ),
            };
            assert_eq!(ingress.target_type(), egress.target_type());

            assert_ne!(id(&ingress), id(&egress));
        }

        #[test]
        fn should_return_different_ids_for_scmp_errors_on_different_targets() {
            let first = interface_down(src_ia(), EGRESS_INTERFACE, vec![1, 2, 3]);
            let second = interface_down(src_ia(), EGRESS_INTERFACE + 1, vec![1, 2, 3]);

            assert_ne!(id(&first), id(&second));
        }

        #[test]
        fn should_return_one_id_for_send_errors_that_differ_only_in_address_and_message() {
            let first = IssueKind::Socket {
                err: SendError::first_hop_unreachable(src_ia(), EGRESS_INTERFACE, None, "first"),
            };
            let address = "192.0.2.1:30041".parse().expect("a socket address");
            let second = IssueKind::Socket {
                err: SendError::first_hop_unreachable(
                    src_ia(),
                    EGRESS_INTERFACE,
                    Some(address),
                    "second",
                ),
            };

            assert_eq!(id(&first), id(&second));
        }

        fn id(issue: &IssueKind) -> u64 {
            let marker = IssueMarker::from_issue(issue, SystemTime::UNIX_EPOCH)
                .expect("the issue has a target");

            issue.dedup_id(&marker)
        }

        /// An external interface down of `interface` in [`src_ia`], sent by `sender`.
        fn interface_down(sender: IsdAsn, interface: u16, quoted_packet: Vec<u8>) -> IssueKind {
            IssueKind::Scmp {
                src_ia: sender,
                error: ScmpExternalInterfaceDown::new(src_ia(), interface, quoted_packet).into(),
            }
        }
    }
}
