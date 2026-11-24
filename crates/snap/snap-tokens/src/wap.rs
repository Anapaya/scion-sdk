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
//! The customer domains of a WAP, as the [`WAP_SPONSOR_DSTS_CLAIM`] lists them.
//!
//! [`WAP_SPONSOR_DSTS_CLAIM`]: crate::v1::WAP_SPONSOR_DSTS_CLAIM

use std::fmt;

/// Maximum length of a DNS name in presentation format.
///
/// RFC 1035 §2.3.4 caps the wire format at 255 octets, which leaves 253 characters for the
/// dotted string.
pub const MAX_NAME_LEN: usize = 253;
/// Maximum length of a single DNS label (RFC 1035 §2.3.4).
pub const MAX_LABEL_LEN: usize = 63;

/// The domain of the server that the WAP forwards to.
///
/// It is the part of the SNI of a WAP connection after the WAP ID and the WAP namespace, e.g.
/// `domain.com` for `id.wap.domain.com`. Authorization grants are held per customer domain, so
/// this is the key a client is authorized against.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CustomerDomain(String);

impl CustomerDomain {
    /// The customer domain of `id.wap.domain.com` is `domain.com`, but a single label is a
    /// valid destination as well.
    const MIN_LABELS: usize = 1;

    /// Creates a customer domain from the given string.
    ///
    /// The name is lowercased and then validated, see [`validate_hostname`].
    pub fn new(mut domain: String) -> Result<Self, HostnameError> {
        domain.make_ascii_lowercase();
        validate_hostname(&domain, Self::MIN_LABELS)?;

        Ok(Self(domain))
    }

    /// Borrows this domain.
    pub fn as_domain(&self) -> CustomerDomainRef<'_> {
        CustomerDomainRef(&self.0)
    }

    /// Returns the domain as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Lets a `HashMap<CustomerDomain, _>` be looked up with a [`CustomerDomainRef`], which does not
/// own the string it points into.
impl std::borrow::Borrow<str> for CustomerDomain {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for CustomerDomain {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl From<CustomerDomainRef<'_>> for CustomerDomain {
    fn from(domain: CustomerDomainRef<'_>) -> Self {
        Self(domain.0.to_owned())
    }
}

impl fmt::Display for CustomerDomain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// A borrowed [`CustomerDomain`], for example the customer domain in the SNI of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CustomerDomainRef<'a>(&'a str);

impl<'a> CustomerDomainRef<'a> {
    /// Borrows `domain` as a customer domain.
    ///
    /// Unlike [`CustomerDomain::new`], this cannot lowercase the name, so it rejects a name with
    /// an uppercase letter.
    pub fn new(domain: &'a str) -> Result<Self, HostnameError> {
        validate_hostname(domain, CustomerDomain::MIN_LABELS)?;

        Ok(Self(domain))
    }

    /// Returns the domain as a string slice.
    pub fn as_str(&self) -> &'a str {
        self.0
    }
}

impl fmt::Display for CustomerDomainRef<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Validates that `name` is a lowercase DNS hostname of at least `min_labels` labels.
///
/// The name follows the hostname syntax of RFC 952 and RFC 1123: every label is non-empty, at
/// most [`MAX_LABEL_LEN`] bytes long and contains only `[a-z0-9-]`.
///
/// This is narrower than DNS itself, which puts no restriction on the content of a label
/// (RFC 2181 §11). It matches what RFC 6066 permits in the SNI extension, where the name is
/// carried in its ASCII form: internationalized names arrive as punycode A-labels and there is
/// no trailing dot.
pub fn validate_hostname(name: &str, min_labels: usize) -> Result<(), HostnameError> {
    if name.len() > MAX_NAME_LEN {
        return Err(HostnameError::NameTooLong);
    }

    if name.split('.').count() < min_labels {
        return Err(HostnameError::TooFewLabels);
    }

    for label in name.split('.') {
        if label.is_empty() {
            return Err(HostnameError::EmptyLabel);
        }
        if label.len() > MAX_LABEL_LEN {
            return Err(HostnameError::LabelTooLong(label.to_owned()));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(HostnameError::InvalidCharacters(label.to_owned()));
        }
    }

    Ok(())
}

/// Returned when a name is not a valid hostname, see [`validate_hostname`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum HostnameError {
    /// The name is longer than [`MAX_NAME_LEN`].
    NameTooLong,
    /// The name has fewer labels than required.
    TooFewLabels,
    /// The name has an empty label, e.g. a trailing dot or two consecutive dots.
    EmptyLabel,
    /// The label is longer than [`MAX_LABEL_LEN`].
    LabelTooLong(String),
    /// The label has characters outside of `[a-z0-9-]`.
    InvalidCharacters(String),
}

impl fmt::Display for HostnameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NameTooLong => write!(f, "the name is longer than {MAX_NAME_LEN} characters"),
            Self::TooFewLabels => write!(f, "the name has too few labels"),
            Self::EmptyLabel => write!(f, "the name has an empty label"),
            Self::LabelTooLong(label) => {
                write!(
                    f,
                    "the label {label:?} is longer than {MAX_LABEL_LEN} characters"
                )
            }
            Self::InvalidCharacters(label) => {
                write!(
                    f,
                    "the label {label:?} contains characters outside of [a-z0-9-]"
                )
            }
        }
    }
}

impl std::error::Error for HostnameError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn should_lowercase_and_accept_a_single_label() {
        let domain = CustomerDomain::new("Shop.Example.COM".to_owned()).unwrap();

        assert_eq!(domain.as_str(), "shop.example.com");
        assert_eq!(domain.to_string(), "shop.example.com");
        assert!(CustomerDomain::new("backend".to_owned()).is_ok());
    }

    #[test]
    fn should_reject_names_that_are_not_hostnames() {
        for (name, want) in [
            ("", HostnameError::EmptyLabel),
            ("example.com.", HostnameError::EmptyLabel),
            ("example..com", HostnameError::EmptyLabel),
            (
                "back end",
                HostnameError::InvalidCharacters("back end".to_owned()),
            ),
            (
                "example.com:443",
                HostnameError::InvalidCharacters("com:443".to_owned()),
            ),
            (
                "bad_domain.com",
                HostnameError::InvalidCharacters("bad_domain".to_owned()),
            ),
        ] {
            assert_eq!(
                CustomerDomain::new(name.to_owned()).unwrap_err(),
                want,
                "for {name:?}"
            );
        }
    }

    #[test]
    fn should_reject_oversized_names() {
        let long_label = "a".repeat(MAX_LABEL_LEN + 1);
        assert_eq!(
            CustomerDomain::new(format!("{long_label}.com")).unwrap_err(),
            HostnameError::LabelTooLong(long_label),
        );

        // Four labels of 63 characters plus the dots are 255 characters.
        let label = "a".repeat(MAX_LABEL_LEN);
        let long_name = [label.as_str(); 4].join(".");
        assert_eq!(
            CustomerDomain::new(long_name).unwrap_err(),
            HostnameError::NameTooLong
        );
    }

    #[test]
    fn should_count_the_labels() {
        assert_eq!(
            validate_hostname("example", 2),
            Err(HostnameError::TooFewLabels)
        );
        assert_eq!(validate_hostname("wap.example", 2), Ok(()));
    }

    #[test]
    fn should_borrow_only_a_valid_lowercase_domain() {
        let owned = CustomerDomain::new("example.com".to_owned()).unwrap();
        let borrowed = CustomerDomainRef::new("example.com").unwrap();

        assert_eq!(owned.as_domain(), borrowed);
        assert_eq!(CustomerDomain::from(borrowed), owned);
        assert_eq!(
            CustomerDomainRef::new("Example.com").unwrap_err(),
            HostnameError::InvalidCharacters("Example".to_owned())
        );
    }
}
