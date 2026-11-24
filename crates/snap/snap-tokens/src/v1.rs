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
//! SNAP token claims version 1.

use std::{collections::BTreeMap, fmt::Display, time::SystemTime};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use scion_sdk_token_validator::validator::Token;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// The private claim that lists the customer domains that a token can sponsor on a WAP.
///
/// The value is a string that holds a JSON array of customer domains, for example
/// `"[\"shop.example.com\", \"api.example.com\"]"`. [`encode_wap_sponsor_dsts`] makes this
/// value.
///
/// A customer domain is the SNI without the WAP ID and the WAP namespace, see
/// [`CustomerDomain`](crate::wap::CustomerDomain).
pub const WAP_SPONSOR_DSTS_CLAIM: &str = "wap_sponsor_dsts";

/// Encodes `dsts`, a list of customer domains, as the value of the [`WAP_SPONSOR_DSTS_CLAIM`].
pub fn encode_wap_sponsor_dsts(dsts: &[impl AsRef<str>]) -> String {
    let dsts: Vec<&str> = dsts.iter().map(AsRef::as_ref).collect();
    serde_json::to_string(&dsts).expect("a list of strings encodes as JSON")
}

/// The version 1 pseudo SCION subscription identifier.
///
/// It is derived as Base64URL(0x00 || UUID_Bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pssid(Uuid);

impl Pssid {
    /// Creates a new V1 PSSID from the given subscription_id.
    pub fn new(subscription_id: Uuid) -> Self {
        Self(subscription_id)
    }
}

impl Display for Pssid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut bytes = Vec::with_capacity(17);
        bytes.push(0x00);
        bytes.extend_from_slice(self.0.as_bytes());
        let encoded = URL_SAFE_NO_PAD.encode(&bytes);
        write!(f, "{}", encoded)
    }
}

impl Serialize for Pssid {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for Pssid {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        let bytes = URL_SAFE_NO_PAD
            .decode(&s)
            .map_err(serde::de::Error::custom)?;

        if bytes.len() != 17 {
            return Err(serde::de::Error::custom(format!(
                "invalid PSSID length: expected 17, got {}",
                bytes.len()
            )));
        }
        if bytes[0] != 0x00 {
            return Err(serde::de::Error::custom(format!(
                "invalid PSSID version: expected 0, got {}",
                bytes[0]
            )));
        }

        let uuid_bytes: [u8; 16] = bytes[1..].try_into().unwrap();
        Ok(Pssid(Uuid::from_bytes(uuid_bytes)))
    }
}

/// The V1 SNAP token claims.
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct SnapTokenClaims {
    /// Version of the token format.
    pub ver: usize,
    /// Issuer (SSR).
    pub iss: String,
    /// Audience (SNAP).
    pub aud: String,
    /// Expiration time (Seconds since epoch).
    pub exp: u64,
    /// Not before (Seconds since epoch).
    pub nbf: u64,
    /// Issued at (Seconds since epoch).
    pub iat: u64,
    /// JWT ID.
    pub jti: String,

    /// The pseudo SCION subscription identifier.
    pub pssid: Pssid,

    /// Arbitrary private claims.
    ///
    /// Usage of `flatten` allows us to handle `aa_acc_subject_id` and other
    /// future claims dynamically without schema changes, while `Token::required_claims`
    /// ensures mandatory ones are present.
    #[serde(flatten)]
    private_claims: BTreeMap<String, serde_json::Value>,
}

impl SnapTokenClaims {
    /// Create a new SnapTokenClaims.
    pub fn new(pssid: Pssid, iat: SystemTime, nbf: SystemTime, exp: SystemTime) -> Self {
        let iat_secs = iat
            .duration_since(SystemTime::UNIX_EPOCH)
            .expect("issued at is before epoch")
            .as_secs();
        let nbf_secs = nbf
            .duration_since(SystemTime::UNIX_EPOCH)
            .expect("not before is before epoch")
            .as_secs();
        let exp_secs = exp
            .duration_since(SystemTime::UNIX_EPOCH)
            .expect("expiration is before epoch")
            .as_secs();

        Self {
            ver: 1,
            iss: "ssr".to_string(),
            aud: "snap".to_string(),
            exp: exp_secs,
            nbf: nbf_secs,
            iat: iat_secs,
            jti: Uuid::new_v4().to_string(),
            pssid,
            private_claims: BTreeMap::new(),
        }
    }

    /// Set a private claim.
    ///
    /// Returns an error if the key is reserved.
    pub fn set_private_claim(
        &mut self,
        key: String,
        value: serde_json::Value,
    ) -> Result<(), String> {
        let reserved = ["ver", "iss", "aud", "exp", "nbf", "iat", "jti", "pssid"];
        if reserved.contains(&key.as_str()) {
            return Err(format!("claim key '{}' is reserved", key));
        }
        self.private_claims.insert(key, value);
        Ok(())
    }

    /// Get private claims.
    pub fn private_claims(&self) -> &BTreeMap<String, serde_json::Value> {
        &self.private_claims
    }

    /// Returns the customer domains of the [`WAP_SPONSOR_DSTS_CLAIM`].
    ///
    /// If the token has no such claim, returns `None`.
    ///
    /// # Errors
    ///
    /// If the claim is not a string that holds a JSON array of strings, returns an error.
    pub fn wap_sponsor_dsts(&self) -> Result<Option<Vec<String>>, serde_json::Error> {
        let Some(value) = self.private_claims.get(WAP_SPONSOR_DSTS_CLAIM) else {
            return Ok(None);
        };

        // Decode the JSON array inside the string.
        let encoded = String::deserialize(value)?;
        let dsts = serde_json::from_str(&encoded)?;

        Ok(Some(dsts))
    }

    /// Sets the [`WAP_SPONSOR_DSTS_CLAIM`] to `dsts`, a list of customer domains.
    ///
    /// If the token already has the claim, the new value replaces it.
    pub fn set_wap_sponsor_dsts(&mut self, dsts: &[String]) {
        self.private_claims.insert(
            WAP_SPONSOR_DSTS_CLAIM.to_owned(),
            encode_wap_sponsor_dsts(dsts).into(),
        );
    }
}

impl Token for SnapTokenClaims {
    fn id(&self) -> String {
        self.jti.clone()
    }

    fn exp_time(&self) -> SystemTime {
        SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(self.exp)
    }

    fn required_claims() -> Vec<&'static str> {
        vec!["ver", "iss", "aud", "exp", "nbf", "iat", "jti", "pssid"]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pssid_derivation() {
        let subscription_id = Uuid::parse_str("123e4567-e89b-12d3-a456-426614174000").unwrap();
        let pssid = Pssid::new(subscription_id);
        assert_eq!(pssid.to_string(), "ABI-RWfomxLTpFZCZhQXQAA");

        // Map back to subscription_id
        let decoded = URL_SAFE_NO_PAD.decode(pssid.to_string()).unwrap();
        assert_eq!(decoded.len(), 17);
        assert_eq!(decoded[0], 0x00);
        let uuid_bytes: [u8; 16] = decoded[1..].try_into().unwrap();
        let derived_uuid = Uuid::from_bytes(uuid_bytes);
        assert_eq!(derived_uuid, subscription_id);

        // Serialization
        let json = serde_json::to_string(&pssid).unwrap();
        assert_eq!(json, "\"ABI-RWfomxLTpFZCZhQXQAA\"");

        // Deserialization
        let pssid2: Pssid = serde_json::from_str(&json).unwrap();
        assert_eq!(pssid2, pssid);
    }

    /// Claims without private claims.
    fn claims() -> SnapTokenClaims {
        let now = SystemTime::now();

        SnapTokenClaims::new(Pssid::new(Uuid::nil()), now, now, now)
    }

    /// Claims with `value` as the raw value of the [`WAP_SPONSOR_DSTS_CLAIM`].
    fn claims_with_raw_dsts(value: serde_json::Value) -> SnapTokenClaims {
        let mut claims = claims();
        claims
            .set_private_claim(WAP_SPONSOR_DSTS_CLAIM.to_owned(), value)
            .unwrap();

        claims
    }

    mod wap_sponsor_dsts {
        use serde_json::json;

        use super::*;

        #[test]
        fn should_return_the_domains_of_a_claim_that_holds_a_json_array_in_a_string() {
            let claims = claims_with_raw_dsts(json!("[\"a.example.com\", \"b.example.com\"]"));

            let dsts = claims.wap_sponsor_dsts().unwrap();

            assert_eq!(
                dsts,
                Some(vec!["a.example.com".to_owned(), "b.example.com".to_owned()])
            );
        }

        #[test]
        fn should_return_none_if_the_token_has_no_claim() {
            assert_eq!(claims().wap_sponsor_dsts().unwrap(), None);
        }

        #[test]
        fn should_fail_if_the_claim_is_a_bare_json_array_and_not_a_string() {
            let claims = claims_with_raw_dsts(json!(["a.example.com"]));

            claims.wap_sponsor_dsts().unwrap_err();
        }

        #[test]
        fn should_fail_if_the_string_does_not_hold_a_json_array_of_strings() {
            for value in ["a.example.com", "[1, 2]", "{\"a\": \"b\"}"] {
                let claims = claims_with_raw_dsts(json!(value));

                claims.wap_sponsor_dsts().unwrap_err();
            }
        }
    }

    mod set_wap_sponsor_dsts {
        use serde_json::json;

        use super::*;

        #[test]
        fn should_write_the_array_as_a_json_string() {
            let mut claims = claims();

            claims.set_wap_sponsor_dsts(&["a.example.com".to_owned()]);

            assert_eq!(
                claims.private_claims().get(WAP_SPONSOR_DSTS_CLAIM),
                Some(&json!("[\"a.example.com\"]"))
            );
        }

        #[test]
        fn should_write_a_claim_that_wap_sponsor_dsts_reads_back() {
            let dsts = vec!["a.example.com".to_owned(), "b.example.com".to_owned()];
            let mut claims = claims();

            claims.set_wap_sponsor_dsts(&dsts);

            assert_eq!(claims.wap_sponsor_dsts().unwrap(), Some(dsts));
        }

        #[test]
        fn should_replace_an_earlier_value() {
            let mut claims = claims();

            claims.set_wap_sponsor_dsts(&["a.example.com".to_owned()]);
            claims.set_wap_sponsor_dsts(&["b.example.com".to_owned()]);

            assert_eq!(
                claims.wap_sponsor_dsts().unwrap(),
                Some(vec!["b.example.com".to_owned()])
            );
        }
    }

    mod encode_wap_sponsor_dsts {
        use super::*;
        use crate::wap::CustomerDomain;

        #[test]
        fn should_encode_domains_as_a_json_array() {
            let dsts = [
                CustomerDomain::new("a.example.com".to_owned()).unwrap(),
                CustomerDomain::new("b.example.com".to_owned()).unwrap(),
            ];

            assert_eq!(
                encode_wap_sponsor_dsts(&dsts),
                r#"["a.example.com","b.example.com"]"#
            );
        }
    }
}
