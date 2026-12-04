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

//! Wrapper type around the extracted SNI from the TLS handshake.
//!
//! Implements logic around the different `domains` we extract from the SNI.
//!
//! The full SNI format is: `<wap-id>.<wap-namespace>.<customer-domain>`
//!
//! Where:
//! 1. `wap-id`: The ID of this WAP instance, pinning the DNS resolution to a specific gateway.
//! 2. `wap-namespace`: A DNS namespace for connections through the WAP. Selected by the customer.
//! 3. `customer-domain`: The domain of the server that the WAP is forwarding to.
//!
//! Naming schemes:
//! 1. [`WapSNI`]: The entire SNI extracted from the TLS handshake.
//!    (`<wap-id>.<wap-namespace>.<customer-domain>`)
//! 2. [`NamespacedDomain`]: The SNI without the WAP ID used for IsdAs resolution.
//!    (`<wap-namespace>.<customer-domain>`)
//! 3. [`CustomerDomain`]: The domain of the server that the WAP forwards to. The WAP also resolves
//!    this domain to the SCION address of the PathGuard Web Gateway. (`<customer-domain>`)

pub use snap_tokens::wap::{CustomerDomain, CustomerDomainRef};
use snap_tokens::wap::{HostnameError, MAX_LABEL_LEN, MAX_NAME_LEN};

/// The extracted, validated SNI from the TLS handshake.
///
/// The expected format is:
/// `<wap-id>.<wap-namespace>.<customer-domain>`
///
/// Where:
/// wap-id: The ID identifying this WAP instance.
/// wap-namespace: A freely choosen namespace for the WAP.
/// customer-domain: The domain of the server that the WAP is forwarding to.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct WapSNI(String);

impl WapSNI {
    /// The `<wap-id>.<wap-namespace>.<customer-domain>` format needs at least three labels.
    const MIN_LABELS: usize = 3;

    /// Creates a new SNI from the given string.
    ///
    /// The name is lowercased and then validated, see `validate_hostname`. DNS is case
    /// insensitive (RFC 4343), so a peer may send any spelling of the same name. Storing the
    /// canonical one keeps the [`PartialEq`] and [`Hash`] implementations of `WapSNI` case
    /// insensitive as well.
    pub fn new(mut sni: String) -> Result<Self, SniFormatError> {
        sni.make_ascii_lowercase();
        validate_hostname(&sni, Self::MIN_LABELS)?;

        Ok(Self(sni))
    }

    /// Returns the Wap ID from the SNI.
    pub fn wap_id(&self) -> &str {
        self.0
            .split('.')
            .next()
            .expect("SNI has at least 3 segments")
    }

    /// Returns the Wap namespace from the SNI.
    pub fn wap_namespace(&self) -> &str {
        self.0
            .split('.')
            .nth(1)
            .expect("SNI has at least 3 segments")
    }

    /// Returns the customer domain from the SNI.
    ///
    /// e.g. for `id.wap.domain.com` it returns `domain.com`
    pub fn customer_domain(&self) -> CustomerDomainRef<'_> {
        // find the second dot and return the rest of the string after it
        let domain = self
            .0
            .splitn(3, '.')
            .last()
            .expect("SNI has at least 3 segments");
        CustomerDomainRef::new(domain).expect("the labels of a valid SNI are valid")
    }

    /// Returns the full SNI string.
    ///
    /// e.g. for `id.wap.domain.com` it returns `id.wap.domain.com`
    pub fn full_domain(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for WapSNI {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// The part of a [`WapSNI`] after the WAP ID.
///
/// e.g. for `id.wap.domain.com` it is `wap.domain.com`.
///
/// A client names this domain before it knows the WAP ID, e.g. to resolve the gateways of a
/// target.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NamespacedDomain(String);

impl NamespacedDomain {
    /// The `<wap-namespace>.<customer-domain>` format needs at least two labels.
    const MIN_LABELS: usize = 2;

    /// Creates a namespaced domain from the given string.
    ///
    /// The name is lowercased and then validated, see `validate_hostname`.
    pub fn new(mut domain: String) -> Result<Self, SniFormatError> {
        domain.make_ascii_lowercase();
        validate_hostname(&domain, Self::MIN_LABELS)?;

        Ok(Self(domain))
    }

    /// Returns the WAP namespace, e.g. `wap` for `wap.domain.com`.
    pub fn wap_namespace(&self) -> &str {
        self.0
            .split('.')
            .next()
            .expect("a namespaced domain has at least 2 labels")
    }

    /// Returns the customer domain, e.g. `domain.com` for `wap.domain.com`.
    pub fn customer_domain(&self) -> CustomerDomainRef<'_> {
        let domain = self
            .0
            .split_once('.')
            .expect("a namespaced domain has at least 2 labels")
            .1;
        CustomerDomainRef::new(domain).expect("the labels of a valid namespaced domain are valid")
    }

    /// Returns the domain as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for NamespacedDomain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Validates that `name` is a lowercase DNS hostname of at least `min_labels` labels, see
/// [`snap_tokens::wap::validate_hostname`].
///
/// The WAP also resolves the customer domain and sends it as the `CONNECT` authority, so the
/// restriction to `[a-z0-9-]` keeps characters that terminate an authority component, such as
/// `/`, `?`, `#`, `@` and `:`, out of the authority.
fn validate_hostname(name: &str, min_labels: usize) -> Result<(), SniFormatError> {
    Ok(snap_tokens::wap::validate_hostname(name, min_labels)?)
}

/// Failures of the SNI and domain parsers of this module.
#[derive(thiserror::Error, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SniFormatError {
    /// The SNI does not have at least three segments.
    #[error("the SNI is not in the expected format: <wap-id>.<wap-namespace>.<customer-domain>")]
    TooFewSegments,
    /// The SNI is longer than a DNS name may be.
    #[error("the SNI is longer than {max} characters", max = MAX_NAME_LEN)]
    NameTooLong,
    /// The SNI contains an empty segment, e.g. a trailing dot or two consecutive dots.
    #[error("the SNI contains an empty segment")]
    EmptyLabel,
    /// A segment of the SNI is longer than a DNS label may be.
    #[error("the segment {0:?} is longer than {max} characters", max = MAX_LABEL_LEN)]
    LabelTooLong(String),
    /// A segment of the SNI contains characters that are not valid in a hostname.
    #[error("the segment {0:?} contains characters outside of [a-z0-9-]")]
    InvalidCharacters(String),
    /// The SNI is an address literal, which RFC 6066 does not permit.
    #[error("the SNI is an address literal")]
    AddressLiteral,
    /// The name is not a valid hostname for a reason that no other variant names.
    #[error("the name is not a valid hostname: {0}")]
    InvalidHostname(HostnameError),
}

impl From<HostnameError> for SniFormatError {
    fn from(err: HostnameError) -> Self {
        match err {
            HostnameError::NameTooLong => Self::NameTooLong,
            HostnameError::TooFewLabels => Self::TooFewSegments,
            HostnameError::EmptyLabel => Self::EmptyLabel,
            HostnameError::LabelTooLong(label) => Self::LabelTooLong(label),
            HostnameError::InvalidCharacters(label) => Self::InvalidCharacters(label),
            other => Self::InvalidHostname(other),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CustomerDomain, MAX_LABEL_LEN, MAX_NAME_LEN, NamespacedDomain, SniFormatError, WapSNI,
    };

    fn sni(s: &str) -> Result<WapSNI, SniFormatError> {
        WapSNI::new(s.to_owned())
    }

    /// A name of [`MAX_NAME_LEN`] characters: `prefix`, three full labels, and a shorter tail.
    fn longest_name(prefix: &str) -> String {
        let label = "a".repeat(MAX_LABEL_LEN);
        let tail = "b".repeat(MAX_NAME_LEN - prefix.len() - 3 * (MAX_LABEL_LEN + 1));
        let name = format!("{prefix}{label}.{label}.{label}.{tail}");
        assert_eq!(name.len(), MAX_NAME_LEN);

        name
    }

    #[test]
    fn accepts_valid_names() {
        let label = "a".repeat(MAX_LABEL_LEN);

        for name in [
            "id.wap.example.com",
            "id.wap.example.co.uk",
            "id-1.wap-2.example.com",
            "0.0.example.com",
            "id.wap.xn--bcher-kva.example",
            &format!("{label}.wap.example.com"),
            &format!("id.{label}.example.com"),
            &longest_name("x.ns."),
        ] {
            assert!(sni(name).is_ok(), "{name} should be accepted");
        }
    }

    #[test]
    fn splits_into_segments() {
        let sni = sni("id.wap.example.com").expect("valid SNI");

        assert_eq!(sni.wap_id(), "id");
        assert_eq!(sni.wap_namespace(), "wap");
        assert_eq!(sni.customer_domain().as_str(), "example.com");
        assert_eq!(sni.full_domain(), "id.wap.example.com");
    }

    #[test]
    fn the_customer_domain_of_an_sni_equals_the_owned_one() {
        let sni = sni("id.wap.example.com").expect("valid SNI");
        let owned = CustomerDomain::new("example.com".to_owned()).expect("valid domain");

        assert_eq!(CustomerDomain::from(sni.customer_domain()), owned);
        assert_eq!(owned.as_domain(), sni.customer_domain());
        assert_eq!(owned.to_string(), "example.com");
    }

    #[test]
    fn domains_are_validated_like_the_sni_but_may_be_shorter() {
        assert!(CustomerDomain::new("backend".to_owned()).is_ok());
        assert_eq!(
            SniFormatError::from(CustomerDomain::new("back end".to_owned()).unwrap_err()),
            SniFormatError::InvalidCharacters("back end".to_owned()),
        );
    }

    #[test]
    fn lowercases_the_name() {
        let sni = sni("ID.Wap.Example.COM").expect("valid SNI");

        assert_eq!(sni.full_domain(), "id.wap.example.com");
        assert_eq!(sni, WapSNI::new("id.wap.example.com".to_owned()).unwrap());
    }

    #[test]
    fn rejects_invalid_names() {
        for (name, want) in [
            ("id.wap", SniFormatError::TooFewSegments),
            ("example.com", SniFormatError::TooFewSegments),
            ("", SniFormatError::TooFewSegments),
            ("id.wap.example.com.", SniFormatError::EmptyLabel),
            ("id.wap..com", SniFormatError::EmptyLabel),
            (".wap.example.com", SniFormatError::EmptyLabel),
            (
                "id.wap.example.com/evil",
                SniFormatError::InvalidCharacters("com/evil".to_owned()),
            ),
            (
                "id.wap.example.com:443",
                SniFormatError::InvalidCharacters("com:443".to_owned()),
            ),
            (
                "id.wap.example.com?a=b",
                SniFormatError::InvalidCharacters("com?a=b".to_owned()),
            ),
            (
                "id.wap.example.com#f",
                SniFormatError::InvalidCharacters("com#f".to_owned()),
            ),
            (
                "id.wap@evil.example.com",
                SniFormatError::InvalidCharacters("wap@evil".to_owned()),
            ),
            (
                "id.wap.exämple.com",
                SniFormatError::InvalidCharacters("exämple".to_owned()),
            ),
            (
                "id.wap.example .com",
                SniFormatError::InvalidCharacters("example ".to_owned()),
            ),
        ] {
            assert_eq!(sni(name).unwrap_err(), want, "for {name:?}");
        }
    }

    #[test]
    fn rejects_oversized_names() {
        let long_label = "a".repeat(MAX_LABEL_LEN + 1);
        assert_eq!(
            sni(&format!("{long_label}.wap.example.com")).unwrap_err(),
            SniFormatError::LabelTooLong(long_label),
        );

        // Four labels of 63 characters plus the dots are 255 characters.
        let label = "a".repeat(MAX_LABEL_LEN);
        let long_name = [label.as_str(); 4].join(".");
        assert_eq!(long_name.len(), 255);
        assert_eq!(sni(&long_name).unwrap_err(), SniFormatError::NameTooLong);
    }

    #[test]
    fn a_namespaced_domain_has_the_parts_of_its_sni() {
        let namespaced = NamespacedDomain::new("Wap.Example.com".to_owned()).unwrap();
        let sni = sni("id.wap.example.com").unwrap();

        assert_eq!(namespaced.as_str(), "wap.example.com");
        assert_eq!(namespaced.wap_namespace(), sni.wap_namespace());
        assert_eq!(namespaced.customer_domain(), sni.customer_domain());
    }

    #[test]
    fn a_namespaced_domain_accepts_the_longest_labels_and_names() {
        let label = "a".repeat(MAX_LABEL_LEN);

        for (case, name) in [
            ("longest namespace", format!("{label}.example.com")),
            ("longest name", longest_name("ns.")),
        ] {
            assert!(NamespacedDomain::new(name).is_ok(), "{case}");
        }
    }

    #[test]
    fn a_namespaced_domain_needs_two_labels() {
        assert!(matches!(
            NamespacedDomain::new("example".to_owned()),
            Err(SniFormatError::TooFewSegments)
        ));
        assert!(NamespacedDomain::new("wap.example".to_owned()).is_ok());
    }
}
