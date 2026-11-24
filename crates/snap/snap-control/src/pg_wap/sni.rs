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
//! 2. [`GatewayDomain`]: The domain used to resolve the WebGateway the WAP should connect to.
//!    (`wg-<wap-namespace>.<customer-domain>`)
//! 3. [`CustomerDomain`]: The domain of the server that the WAP is forwarding to.
//!    (`<customer-domain>`)
//! 4. [`NamespacedDomain`]: The SNI without the WAP ID used for IsdAs resolution.
//!    (`<wap-namespace>.<customer-domain>`)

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

        let sni = Self(sni);
        validate_gateway_domain(sni.wap_namespace(), sni.customer_domain().as_str())?;

        Ok(sni)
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

    /// The suffix appended to the Gateway Domain
    pub const GATEWAY_DOMAIN_SUFFIX: &str = "wg";
    /// The gateway domain is used for the WAP to resolve the WebGateway it should connect to.
    ///
    /// The gateway domain is a combination of:
    /// GATEWAY_DOMAIN_SUFFIX + "-" + wap_namespace + "." + customer_domain
    ///
    /// e.g. `id.wap.domain.com` -> `wg-wap.domain.com`
    ///
    /// [`WapSNI::new`] rejects names whose gateway domain is not a valid hostname.
    pub fn gateway_domain(&self) -> GatewayDomain {
        gateway_domain(self.wap_namespace(), self.customer_domain().as_str())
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

        let domain = Self(domain);
        validate_gateway_domain(domain.wap_namespace(), domain.customer_domain().as_str())?;

        Ok(domain)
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

    /// Returns the gateway domain.
    pub fn gateway_domain(&self) -> GatewayDomain {
        gateway_domain(self.wap_namespace(), self.customer_domain().as_str())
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

/// Builds the gateway domain `wg-<wap_namespace>.<customer_domain>`.
fn gateway_domain(wap_namespace: &str, customer_domain: &str) -> GatewayDomain {
    GatewayDomain(format!(
        "{}-{wap_namespace}.{customer_domain}",
        WapSNI::GATEWAY_DOMAIN_SUFFIX
    ))
}

/// The domain the WAP resolves to find the WebGateway it connects to.
///
/// e.g. for `id.wap.domain.com` it is `wg-wap.domain.com`.
///
/// This is derived from a [`WapSNI`], see [`WapSNI::gateway_domain`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct GatewayDomain(String);

impl GatewayDomain {
    /// A gateway domain is `wg-<wap-namespace>.<customer-domain>`.
    const MIN_LABELS: usize = 2;

    /// Creates a gateway domain from the given string.
    ///
    /// The name is lowercased and then validated, see `validate_hostname`.
    pub fn new(mut domain: String) -> Result<Self, SniFormatError> {
        domain.make_ascii_lowercase();
        validate_hostname(&domain, Self::MIN_LABELS)?;

        Ok(Self(domain))
    }

    /// Borrows this domain.
    pub fn as_domain(&self) -> GatewayDomainRef<'_> {
        GatewayDomainRef(&self.0)
    }

    /// Returns the domain as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for GatewayDomain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// A borrowed [`GatewayDomain`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GatewayDomainRef<'a>(&'a str);

impl<'a> GatewayDomainRef<'a> {
    /// Returns the domain as a string slice.
    pub fn as_str(&self) -> &'a str {
        self.0
    }
}

impl From<GatewayDomainRef<'_>> for GatewayDomain {
    fn from(domain: GatewayDomainRef<'_>) -> Self {
        Self(domain.0.to_owned())
    }
}

impl std::fmt::Display for GatewayDomainRef<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Length of the `wg-` prefix that [`WapSNI::gateway_domain`] puts in front of the namespace.
const GATEWAY_PREFIX_LEN: usize = WapSNI::GATEWAY_DOMAIN_SUFFIX.len() + 1;
/// Maximum length of the WAP namespace label, so that `wg-<wap-namespace>` fits in one label.
const MAX_WAP_NAMESPACE_LEN: usize = MAX_LABEL_LEN - GATEWAY_PREFIX_LEN;

/// Validates that the gateway domain of `wap_namespace` and `customer_domain` stays within
/// [`MAX_LABEL_LEN`] and [`MAX_NAME_LEN`].
///
/// Both parts are valid hostnames already, so only the `wg-` prefix can break the caps.
fn validate_gateway_domain(
    wap_namespace: &str,
    customer_domain: &str,
) -> Result<(), SniFormatError> {
    if wap_namespace.len() > MAX_WAP_NAMESPACE_LEN {
        return Err(SniFormatError::WapNamespaceTooLong(
            wap_namespace.to_owned(),
        ));
    }

    let len = GATEWAY_PREFIX_LEN + wap_namespace.len() + 1 + customer_domain.len();
    if len > MAX_NAME_LEN {
        return Err(SniFormatError::GatewayDomainTooLong);
    }

    Ok(())
}

/// Validates that `name` is a lowercase DNS hostname of at least `min_labels` labels, see
/// [`snap_tokens::wap::validate_hostname`].
///
/// The names are also interpolated into [`WapSNI::gateway_domain`] and resolved from there, so
/// the restriction to `[a-z0-9-]` keeps characters that terminate an authority component, such
/// as `/`, `?`, `#`, `@` and `:`, out of the derived name.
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
    /// The WAP namespace is too long to carry the `wg-` prefix in one DNS label.
    #[error(
        "the WAP namespace {0:?} is longer than {max} characters",
        max = MAX_WAP_NAMESPACE_LEN
    )]
    WapNamespaceTooLong(String),
    /// The gateway domain derived from the name is longer than a DNS name may be.
    #[error("the gateway domain is longer than {max} characters", max = MAX_NAME_LEN)]
    GatewayDomainTooLong,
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
        CustomerDomain, GatewayDomain, MAX_LABEL_LEN, MAX_NAME_LEN, MAX_WAP_NAMESPACE_LEN,
        NamespacedDomain, SniFormatError, WapSNI,
    };

    fn sni(s: &str) -> Result<WapSNI, SniFormatError> {
        WapSNI::new(s.to_owned())
    }

    #[test]
    fn accepts_valid_names() {
        for name in [
            "id.wap.example.com",
            "id.wap.example.co.uk",
            "id-1.wap-2.example.com",
            "0.0.example.com",
            "id.wap.xn--bcher-kva.example",
            &format!("{}.wap.example.com", "a".repeat(MAX_LABEL_LEN)),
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
        assert_eq!(sni.gateway_domain().as_str(), "wg-wap.example.com");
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

        assert!(GatewayDomain::new("wg-wap.example.com".to_owned()).is_ok());
        assert_eq!(
            GatewayDomain::new("wg".to_owned()).unwrap_err(),
            SniFormatError::TooFewSegments,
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
    fn the_gateway_label_of_the_longest_namespace_fits() {
        let namespace = "a".repeat(MAX_WAP_NAMESPACE_LEN);
        let sni = sni(&format!("id.{namespace}.example.com")).expect("valid SNI");
        let gateway_label = sni
            .gateway_domain()
            .as_str()
            .split('.')
            .next()
            .unwrap()
            .len();

        assert_eq!(gateway_label, MAX_LABEL_LEN);
    }

    #[test]
    fn rejects_namespaces_that_overflow_the_gateway_label() {
        let namespace = "a".repeat(MAX_WAP_NAMESPACE_LEN + 1);
        let want = SniFormatError::WapNamespaceTooLong(namespace.clone());

        assert_eq!(
            sni(&format!("id.{namespace}.example.com")).unwrap_err(),
            want
        );
        assert_eq!(
            NamespacedDomain::new(format!("{namespace}.example.com")).unwrap_err(),
            want,
        );
    }

    #[test]
    fn rejects_names_whose_gateway_domain_is_too_long() {
        // The gateway domain replaces `<wap-id>.` with `wg-`, so a one character WAP ID makes
        // it one character longer than the SNI.
        assert_eq!(
            sni(&format!("x.{}", namespaced_of_len(MAX_NAME_LEN - 2))).unwrap_err(),
            SniFormatError::GatewayDomainTooLong,
        );
        let longest = sni(&format!("xy.{}", namespaced_of_len(MAX_NAME_LEN - 3))).unwrap();
        assert!(GatewayDomain::new(longest.gateway_domain().to_string()).is_ok());

        // The gateway domain puts `wg-` in front of a namespaced domain.
        assert_eq!(
            NamespacedDomain::new(namespaced_of_len(MAX_NAME_LEN - 2)).unwrap_err(),
            SniFormatError::GatewayDomainTooLong,
        );
        let longest = NamespacedDomain::new(namespaced_of_len(MAX_NAME_LEN - 3)).unwrap();
        assert!(GatewayDomain::new(longest.gateway_domain().to_string()).is_ok());

        return;

        fn namespaced_of_len(len: usize) -> String {
            let label = "a".repeat(MAX_LABEL_LEN);
            let tail = "b".repeat(len - "ns.".len() - 3 * (MAX_LABEL_LEN + 1));
            format!("ns.{label}.{label}.{label}.{tail}")
        }
    }

    #[test]
    fn a_namespaced_domain_resolves_the_gateway_domain_of_its_sni() {
        let namespaced = NamespacedDomain::new("Wap.Example.com".to_owned()).unwrap();
        let sni = sni("id.wap.example.com").unwrap();

        assert_eq!(namespaced.as_str(), "wap.example.com");
        assert_eq!(namespaced.wap_namespace(), sni.wap_namespace());
        assert_eq!(namespaced.customer_domain(), sni.customer_domain());
        assert_eq!(namespaced.gateway_domain(), sni.gateway_domain());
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
