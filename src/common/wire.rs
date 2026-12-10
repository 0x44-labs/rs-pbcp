use std::str::FromStr;

use http::uri::PathAndQuery;
use serde::Serialize;
#[cfg(feature = "zeroize")]
use zeroize::Zeroize;

use crate::errors::PbcpError;

pub(crate) trait Wire: Serialize {
    /// Serialise this value into the path and query components of a URI,
    /// using the given path.
    ///
    /// Returns an error if the path is invalid or the result is not a
    /// valid [path and query](http::uri::PathAndQuery).
    fn path_and_query(&self, path: &str) -> Result<PathAndQuery, PbcpError>
    where
        Self: Sized,
    {
        PathAndQuery::try_from(path)
            .ok()
            .filter(|v| v.path() == path)
            .ok_or(PbcpError::UriPath)?;

        let mut querystring = serde_qs::to_string(self)?;
        let mut s = format!("{path}?{querystring}");

        let p_and_q = PathAndQuery::from_str(&s);

        #[cfg(feature = "zeroize")]
        {
            querystring.zeroize();
            s.zeroize();
        }

        Ok(p_and_q?)
    }
}

pub(crate) mod b64url_vec {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use serde::{Deserialize, Deserializer, Serializer, de::Visitor};
    #[cfg(feature = "zeroize")]
    use zeroize::Zeroize;

    pub(crate) fn serialize<S: Serializer>(
        v: &Vec<u8>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        if !s.is_human_readable() {
            return s.serialize_bytes(v);
        }

        let mut encoded = URL_SAFE_NO_PAD.encode(v);
        let serialized = s.serialize_str(&encoded);

        #[cfg(feature = "zeroize")]
        encoded.zeroize();

        serialized
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Vec<u8>, D::Error> {
        if !d.is_human_readable() {
            return d.deserialize_byte_buf(BytesVisitor);
        }

        let mut input = String::deserialize(d)?;
        let deserialized = URL_SAFE_NO_PAD.decode(&input).map_err(|_| {
            <D::Error as serde::de::Error>::custom("invalid base64")
        });

        #[cfg(feature = "zeroize")]
        input.zeroize();

        deserialized
    }

    struct BytesVisitor;

    impl Visitor<'_> for BytesVisitor {
        type Value = Vec<u8>;

        fn expecting(
            &self,
            formatter: &mut std::fmt::Formatter,
        ) -> std::fmt::Result {
            formatter.write_str("a byte string")
        }

        fn visit_byte_buf<E>(self, v: Vec<u8>) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(v)
        }
    }
}

pub(crate) mod claim_names {
    use std::collections::BTreeSet;

    use percent_encoding::{
        NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode,
    };
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    #[cfg(feature = "zeroize")]
    use zeroize::Zeroize;

    pub(crate) fn serialize<S: Serializer>(
        v: &BTreeSet<String>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        if !s.is_human_readable() {
            return v.serialize(s);
        }

        let mut encoded = v
            .iter()
            .map(|name| utf8_percent_encode(name, NON_ALPHANUMERIC).to_string())
            .collect::<Vec<_>>()
            .join(",");
        let serialized = s.serialize_str(&encoded);

        #[cfg(feature = "zeroize")]
        encoded.zeroize();

        serialized
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<BTreeSet<String>, D::Error> {
        if !d.is_human_readable() {
            return BTreeSet::<String>::deserialize(d);
        }

        let mut input = String::deserialize(d)?;
        let deserialized = input
            .split(',')
            .map(|segment| {
                percent_decode_str(segment)
                    .decode_utf8()
                    .map(|name| name.into_owned())
            })
            .collect::<Result<BTreeSet<String>, _>>()
            .map_err(|_| {
                <D::Error as serde::de::Error>::custom(
                    "invalid claim name escape",
                )
            });

        #[cfg(feature = "zeroize")]
        input.zeroize();

        deserialized
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use serde::Deserialize;

    use crate::common::Claims;

    use super::*;

    #[derive(Serialize)]
    struct Query {
        id: u8,
        name: &'static str,
    }

    impl Wire for Query {}

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct B64UrlVec(#[serde(with = "b64url_vec")] Vec<u8>);

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct ClaimNames(#[serde(with = "claim_names")] BTreeSet<String>);

    fn claims() -> Claims {
        Claims::builder()
            .claim("iss", "https://humanity.example")
            .claim("sub", "Homo sapiens")
            .claim("aud", "https://humans-only.example")
            .claim("iat", 1786554930)
            .claim("exp", 1786561137)
            .build()
    }

    #[test]
    fn path_and_query_serialises_fields() {
        let query = Query {
            id: 42,
            name: "Human",
        };

        for (path, expected) in [
            ("/", "/?id=42&name=Human"),
            ("/path/to/resource/", "/path/to/resource/?id=42&name=Human"),
            ("/path/to/resource", "/path/to/resource?id=42&name=Human"),
        ] {
            let p_and_q = query
                .path_and_query(path)
                .expect("valid path and query serialises");
            assert_eq!(p_and_q.as_str(), expected);
        }
    }

    #[test]
    fn path_and_query_rejects_invalid_path() {
        let query = Query {
            id: 42,
            name: "Human",
        };

        for path in ["", "path", "/path?x=1", "/path#fragment"] {
            let result = query.path_and_query(path);
            assert!(matches!(result.err(), Some(PbcpError::UriPath)));
        }
    }

    #[test]
    fn b64url_vec_round_trip() {
        let claims = claims();
        let original = B64UrlVec(
            claims
                .to_bytes()
                .expect("valid Claims serialise to canonical JSON bytes")
                .to_vec(),
        );

        // Human-readable (JSON): serialised as a base64url string
        let json =
            serde_json::to_string(&original).expect("valid bytes serialise");

        let json_reconstructed: B64UrlVec = serde_json::from_str(&json)
            .expect("valid base64url string deserialises");
        assert_eq!(original, json_reconstructed);

        // Non-human-readable (CBOR): serialised as a raw byte string
        let mut cbor = Vec::new();

        ciborium::into_writer(&original, &mut cbor)
            .expect("valid bytes serialise");
        let cbor_value: ciborium::Value =
            ciborium::from_reader(cbor.as_slice()).expect("valid CBOR");
        assert_eq!(cbor_value, ciborium::Value::Bytes(original.0.clone()));

        let cbor_reconstructed: B64UrlVec =
            ciborium::from_reader(cbor.as_slice())
                .expect("valid CBOR byte string deserialises");
        assert_eq!(original, cbor_reconstructed);
    }

    #[test]
    fn b64url_vec_rejects_invalid() {
        // Human-readable (JSON): string that is not valid base64url
        let json_err = serde_json::from_str::<B64UrlVec>("\"!\"").unwrap_err();
        assert!(json_err.to_string().contains("invalid base64"));

        // Non-human-readable (CBOR): empty array instead of a byte string
        let cbor_err =
            ciborium::from_reader::<B64UrlVec, _>([0x80_u8].as_slice())
                .unwrap_err();
        assert!(cbor_err.to_string().contains("a byte string"));
    }

    #[test]
    fn claim_names_round_trip() {
        let original = ClaimNames(BTreeSet::from([
            "iss".into(),
            "sub".into(),
            "aud".into(),
            "iat".into(),
            "exp".into(),
        ]));

        // Human-readable (JSON): serialised as a comma-separated
        // percent-encoded string
        let json =
            serde_json::to_string(&original).expect("valid names serialise");
        let json_reconstructed: ClaimNames = serde_json::from_str(&json)
            .expect("valid escaped string deserialises");
        assert_eq!(original, json_reconstructed);

        // Non-human-readable (CBOR): serialised as an array of text strings
        let mut cbor = Vec::new();

        ciborium::into_writer(&original, &mut cbor)
            .expect("valid names serialise");
        let cbor_value: ciborium::Value =
            ciborium::from_reader(cbor.as_slice()).expect("valid CBOR");
        assert_eq!(
            cbor_value,
            ciborium::Value::Array(
                original
                    .0
                    .iter()
                    .cloned()
                    .map(ciborium::Value::Text)
                    .collect()
            )
        );

        let cbor_reconstructed: ClaimNames =
            ciborium::from_reader(cbor.as_slice())
                .expect("valid CBOR array deserialises");
        assert_eq!(original, cbor_reconstructed);
    }

    #[test]
    fn claim_names_rejects_non_utf8() {
        // %FF decodes to a byte that is never valid in UTF-8
        let mut deserializer = serde_json::Deserializer::from_str(r#""%FF""#);

        let err = claim_names::deserialize(&mut deserializer).unwrap_err();

        assert!(err.to_string().contains("invalid claim name escape"));
    }
}
