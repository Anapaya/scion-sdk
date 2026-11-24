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

//! Models of the WAP control plane API, and the trait that serves them.
//!
//! There is one model per message of the `anapaya.wap.v1.WapControl` service.
//!
//! A model is the  parsed and validated form of its message.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    time::SystemTime,
};

use scion_sdk_token_validator::validator::Token;
use sciparse::{identifier::isd_asn::IsdAsn, segment::SignedPathSegment};
use snap_tokens::{AnyClaims, v1::WAP_SPONSOR_DSTS_CLAIM};

use crate::pg_wap::sni::{CustomerDomain, NamespacedDomain, SniFormatError};

/// A request to authorize a client for a set of targets.
///
/// The model of `anapaya.wap.v1.AuthorizeTargetsRequest`.
#[derive(Debug)]
pub struct AuthorizeTargetsRequest {
    /// The targets to authorize, with the private segments granted towards each of them.
    ///
    /// The key is the customer domain of the target, i.e. the part of the SNI that follows the
    /// WAP ID and the namespace. A client cannot know the WAP ID it has to use before it has the
    /// response to this request, and grants are held per customer domain, see
    /// [`GrantManager::authorize`](crate::pg_wap::grants::GrantManager::authorize).
    pub targets: BTreeMap<CustomerDomain, AuthSegments>,
}

/// The private segments granted towards one target.
///
/// The model of `anapaya.wap.v1.AuthSegments`. The segments a client grants here are the ones
/// the WAP cannot look up itself, typically because they come from a Hidden Segment Directory.
///
/// The three kinds are kept apart because that is how a client obtains them. The grants they turn
/// into only distinguish core from non-core segments, see
/// [`GrantedSegmentId`](crate::pg_wap::grants::GrantedSegmentId).
#[derive(Debug, Default)]
pub struct AuthSegments {
    /// The up segments granted for the target.
    pub up_segments: Vec<SignedPathSegment>,
    /// The down segments granted for the target.
    pub down_segments: Vec<SignedPathSegment>,
    /// The core segments granted for the target.
    pub core_segments: Vec<SignedPathSegment>,
}

impl AuthSegments {
    /// The number of segments granted here, over all three kinds.
    pub fn count(&self) -> usize {
        self.up_segments.len() + self.down_segments.len() + self.core_segments.len()
    }
}

/// The sponsor of an [`AuthorizeTargetsRequest`], from the SNAP token of the request.
///
/// The sponsor pays for the traffic to its targets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sponsor {
    /// The `pssid` of the sponsored subscription.
    pub pssid: String,
    /// The targets that the sponsor pays for, from the [`WAP_SPONSOR_DSTS_CLAIM`].
    pub targets: BTreeSet<CustomerDomain>,
    /// The expiry of the sponsor's SNAP token.
    pub valid_until: SystemTime,
}

impl Sponsor {
    /// Reads the sponsor from the `pssid`, the expiry, and the sponsor claim of `claims`.
    ///
    /// # Errors
    ///
    /// If the claim is missing, invalid, or empty, returns a [`SponsorError`].
    pub fn from_claims(claims: &AnyClaims) -> Result<Self, SponsorError> {
        let dsts = claims
            .wap_sponsor_dsts()
            .map_err(SponsorError::InvalidClaim)?
            .ok_or(SponsorError::MissingClaim)?;

        // One invalid entry rejects the whole claim, so a wrong AA config shows at once.
        let mut targets = BTreeSet::new();
        for dst in dsts {
            let target = CustomerDomain::new(dst.clone()).map_err(|source| {
                SponsorError::InvalidDomain {
                    domain: dst,
                    source: source.into(),
                }
            })?;

            targets.insert(target);
        }

        // A sponsor without targets pays for nothing, so the token is useless on a WAP.
        if targets.is_empty() {
            return Err(SponsorError::EmptyClaim);
        }

        Ok(Self {
            pssid: claims.pssid(),
            targets,
            valid_until: claims.exp_time(),
        })
    }
}

/// Returned when the SNAP token of a request names no valid [`Sponsor`].
///
/// The client needs a different SNAP token.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SponsorError {
    /// The token has no sponsor claim.
    #[error("the SNAP token has no {claim} claim", claim = WAP_SPONSOR_DSTS_CLAIM)]
    MissingClaim,
    /// The claim is not a string that holds a JSON array of strings.
    #[error("the SNAP token has an invalid {claim} claim: {0}", claim = WAP_SPONSOR_DSTS_CLAIM)]
    InvalidClaim(#[source] serde_json::Error),
    /// The claim lists no customer domain.
    #[error("the {claim} claim of the SNAP token lists no domain", claim = WAP_SPONSOR_DSTS_CLAIM)]
    EmptyClaim,
    /// An entry of the claim is not a valid domain.
    #[error(
        "the {claim} claim holds the invalid domain {domain:?}: {source}",
        claim = WAP_SPONSOR_DSTS_CLAIM
    )]
    InvalidDomain {
        /// The entry as it is in the claim.
        domain: String,
        /// Why the entry is not a valid domain.
        source: SniFormatError,
    },
}

/// The grant handed out in response to an [`AuthorizeTargetsRequest`].
///
/// The model of `anapaya.wap.v1.AuthorizeTargetsResponse`.
#[derive(Debug)]
pub struct AuthorizeTargetsResponse {
    /// The IP address the grant was handed out for, reflected back to the client.
    pub client_ip: IpAddr,
    /// The ID of the WAP that handled the request.
    ///
    /// The grant is only valid on this WAP, so the client has to address it in the SNI of the
    /// data plane connections that follow, see [`WapSNI`](crate::pg_wap::sni::WapSNI).
    pub wap_id: String,
    /// The port the data plane of that WAP listens on.
    pub data_plane_port: u16,
    /// When the grant expires, i.e. by when the client has to have authorized again.
    pub expiry_time: SystemTime,
}

/// The failures a [`ControlServiceAPIHandler`] reports.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AuthorizeTargetsError {
    /// The client has to send a different request.
    #[error("{0}")]
    InvalidRequest(String),
    /// The client is over a grant limit.
    #[error("{0}")]
    LimitReached(String),
    /// The SNAP token of the request does not sponsor a target of the request.
    #[error("{0}")]
    NotSponsored(String),
    /// Internal error. The endpoint logs it and returns a fixed message.
    #[error(transparent)]
    Internal(#[from] anyhow::Error),
}

/// A request to resolve the gateways of a domain.
///
/// The model of `anapaya.wap.v1.ResolveDomainRequest`.
#[derive(Debug)]
pub struct ResolveDomainRequest {
    /// The part of the data plane SNI after the WAP ID.
    pub domain: NamespacedDomain,
}

/// The ISD-ASes a [`ResolveDomainRequest`] resolved to.
///
/// The model of `anapaya.wap.v1.ResolveDomainResponse`.
#[derive(Debug, PartialEq, Eq)]
pub struct ResolveDomainResponse {
    /// The ISD-ASes of the gateways, each once.
    pub isd_ases: Vec<IsdAsn>,
}

/// The failures of [`ControlServiceAPIHandler::resolve_domain`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ResolveDomainError {
    /// The domain has no SCION gateway.
    #[error("{0}")]
    NotFound(String),
    /// The DNS lookup failed. A retry can succeed. The endpoint logs it and returns a fixed
    /// message.
    #[error(transparent)]
    Unavailable(anyhow::Error),
}

/// Serves the requests of the `anapaya.wap.v1.WapControl` service.
///
/// Implemented by the WAP control plane and served by
/// [`nest_crpc_api`](super::api::nest_crpc_api).
#[async_trait::async_trait]
pub trait ControlServiceAPIHandler: Send + Sync {
    /// Authorizes `client_ip` for the targets and segments of `request`, as of `now`.
    ///
    /// `client_ip` is the address the request arrived from, not one the request itself names, so a
    /// client cannot ask for a grant on somebody else's address.
    ///
    /// If `sponsor` does not pay for a target of `request`, the call fails with
    /// [`AuthorizeTargetsError::NotSponsored`].
    ///
    /// Grants are additive and are never shortened, so a client refreshes its authorization by
    /// calling this again before the returned expiry, see
    /// [`GrantManager::authorize`](crate::pg_wap::grants::GrantManager::authorize).
    ///
    /// Returned error carries an HTTP status code and a human-readable message.
    fn authorize_targets(
        &self,
        client_ip: IpAddr,
        sponsor: Sponsor,
        request: AuthorizeTargetsRequest,
        now: SystemTime,
    ) -> Result<AuthorizeTargetsResponse, AuthorizeTargetsError>;

    /// Resolves the gateways of `request`, as of `now`.
    ///
    /// Returns the gateways the data plane connects to for an SNI with this domain after the WAP
    /// ID.
    async fn resolve_domain(
        &self,
        request: ResolveDomainRequest,
        now: SystemTime,
    ) -> Result<ResolveDomainResponse, ResolveDomainError>;
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const PSSID: &str = "AAAAAAAAAAAAAAAAAAAAAAA";
    /// The `exp` of the claims in these tests, in seconds since the UNIX epoch.
    const EXP_SECS: u64 = 2_000_000_000;

    /// V1 claims with `dsts` as the raw value of the sponsor claim, or without the claim.
    fn v1_claims(dsts: Option<serde_json::Value>) -> AnyClaims {
        let mut claims = json!({
            "ver": 1,
            "iss": "ssr",
            "aud": "snap",
            "exp": EXP_SECS,
            "nbf": 1_000,
            "iat": 1_000,
            "jti": "jti",
            "pssid": PSSID,
        });
        if let Some(dsts) = dsts {
            claims[WAP_SPONSOR_DSTS_CLAIM] = dsts;
        }

        serde_json::from_value(claims).expect("valid V1 claims")
    }

    fn domain(name: &str) -> CustomerDomain {
        CustomerDomain::new(name.to_owned()).expect("a valid domain")
    }

    mod from_claims {
        use super::*;

        #[test]
        fn should_take_the_pssid_the_expiry_and_the_domains_of_the_claim() {
            let claims = v1_claims(Some(json!("[\"a.example.com\", \"b.example.com\"]")));

            let sponsor = Sponsor::from_claims(&claims).unwrap();

            assert_eq!(
                sponsor,
                Sponsor {
                    pssid: PSSID.to_owned(),
                    targets: [domain("a.example.com"), domain("b.example.com")].into(),
                    valid_until: SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(EXP_SECS),
                }
            );
        }

        #[test]
        fn should_store_each_domain_in_lowercase() {
            let claims = v1_claims(Some(json!("[\"Shop.Example.COM\"]")));

            let sponsor = Sponsor::from_claims(&claims).unwrap();

            assert_eq!(sponsor.targets, [domain("shop.example.com")].into());
            assert_eq!(
                sponsor.targets.first().unwrap().as_str(),
                "shop.example.com"
            );
        }

        #[test]
        fn should_fail_with_the_matching_error_for_each_invalid_sponsor_claim() {
            let v0: AnyClaims = serde_json::from_value(json!({
                "jti": "jti",
                "exp": 2_000_000_000,
                "pssid": "ef16640f-0fa9-4360-be74-dbeec7ab4f9a",
            }))
            .expect("valid V0 claims");

            type Check = fn(&SponsorError) -> bool;
            // (case, claims, the check of the error)
            let cases: [(&str, AnyClaims, Check); 5] = [
                ("no claim", v1_claims(None), |e| {
                    matches!(e, SponsorError::MissingClaim)
                }),
                ("V0 token", v0, |e| matches!(e, SponsorError::MissingClaim)),
                ("empty list", v1_claims(Some(json!("[]"))), |e| {
                    matches!(e, SponsorError::EmptyClaim)
                }),
                (
                    "bare array",
                    v1_claims(Some(json!(["a.example.com"]))),
                    |e| matches!(e, SponsorError::InvalidClaim(_)),
                ),
                (
                    "one invalid domain",
                    v1_claims(Some(json!("[\"a.example.com\", \"not a domain\"]"))),
                    |e| matches!(e, SponsorError::InvalidDomain { domain, .. } if domain == "not a domain"),
                ),
            ];

            for (case, claims, check) in cases {
                let err = Sponsor::from_claims(&claims).expect_err(case);

                assert!(check(&err), "{case}: {err:?}");
            }
        }
    }
}
