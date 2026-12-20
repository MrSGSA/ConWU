//! RFC 8785 for the CT subset (small non-negative integers, no floats).
//! Parse into a rejecting visitor before decoding any typed request.
use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use p256::ecdsa::{
    Signature, SigningKey, VerifyingKey,
    signature::{Signer, Verifier},
};
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{self, DeserializeOwned, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Map, Value};
use std::fmt;

struct Unique(Value);
impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Only;
        impl<'de> Visitor<'de> for Only {
            type Value = Unique;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("CT JSON")
            }
            fn visit_bool<E>(self, v: bool) -> Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_unit<E>(self) -> Result<Unique, E> {
                Ok(Unique(Value::Null))
            }
            fn visit_str<E>(self, v: &str) -> Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Unique, E> {
                Ok(Unique(
                    u32::try_from(v)
                        .map_err(|_| E::custom("u64 requires decimal string"))?
                        .into(),
                ))
            }
            fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> Result<Unique, S::Error> {
                let mut vals = Vec::new();
                while let Some(x) = seq.next_element::<Unique>()? {
                    vals.push(x.0)
                }
                Ok(Unique(Value::Array(vals)))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Unique, A::Error> {
                let mut fields = Map::new();
                while let Some(name) = map.next_key::<String>()? {
                    if fields.contains_key(&name) {
                        return Err(de::Error::custom("duplicate key"));
                    }
                    fields.insert(name, map.next_value::<Unique>()?.0);
                }
                Ok(Unique(Value::Object(fields)))
            }
        }
        d.deserialize_any(Only)
    }
}
pub fn parse(bytes: &[u8]) -> Result<Value> {
    Ok(serde_json::from_slice::<Unique>(bytes)?.0)
}
pub fn decode<T: DeserializeOwned>(v: &Value) -> Result<T> {
    Ok(serde_json::from_value(v.clone())?)
}
pub fn canon(v: &impl Serialize) -> Result<Vec<u8>> {
    fn write(v: &Value, b: &mut Vec<u8>, depth: usize) -> Result<()> {
        ensure!(depth <= 32, "nested JSON");
        match v {
            Value::Array(values) => {
                b.push(b'[');
                for (i, item) in values.iter().enumerate() {
                    if i > 0 {
                        b.push(b',')
                    }
                    write(item, b, depth + 1)?;
                }
                b.push(b']')
            }
            Value::Object(map) => {
                let mut entries: Vec<_> = map.iter().collect();
                entries.sort_unstable_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
                b.push(b'{');
                for (i, (k, item)) in entries.into_iter().enumerate() {
                    if i > 0 {
                        b.push(b',')
                    }
                    serde_json::to_writer(&mut *b, k)?;
                    b.push(b':');
                    write(item, b, depth + 1)?;
                }
                b.push(b'}')
            }
            Value::Number(n) => {
                ensure!(
                    n.as_u64().is_some_and(|u| u <= u32::MAX.into()),
                    "unsigned CT subset"
                );
                serde_json::to_writer(b, n)?
            }
            _ => serde_json::to_writer(b, v)?,
        }
        Ok(())
    }
    let mut data = Vec::new();
    write(&serde_json::to_value(v)?, &mut data, 0)?;
    Ok(data)
}
pub fn b64(b: impl AsRef<[u8]>) -> String {
    B64.encode(b)
}
pub fn unb64(s: &str) -> Result<Vec<u8>> {
    let v = B64.decode(s)?;
    ensure!(b64(&v) == s, "not unpadded base64url");
    Ok(v)
}
pub fn bytes<const N: usize>(s: &str) -> Result<[u8; N]> {
    unb64(s)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("field length"))
}
pub fn dec(s: &str) -> Result<u64> {
    ensure!(
        s.len() <= 20 && s.bytes().all(|c| c.is_ascii_digit()) && (s == "0" || !s.starts_with('0')),
        "decimal"
    );
    s.parse().context("decimal range")
}
pub fn number(v: &Value) -> Result<u64> {
    dec(v.as_str().context("expected decimal")?)
}
pub fn id() -> String {
    b64(crate::random_id())
}
pub fn vk(s: &str) -> Result<VerifyingKey> {
    Ok(VerifyingKey::from_sec1_bytes(&bytes::<33>(s)?)?)
}
pub fn pk(sk: &SigningKey) -> String {
    b64(sk.verifying_key().to_encoded_point(true).as_bytes())
}
pub fn sign(sk: &SigningKey, domain: &[u8], bytes: &[u8]) -> String {
    let sig: Signature = sk.sign(&[domain, b"\0", bytes].concat());
    b64(sig.to_bytes())
}
pub fn verify(key: &VerifyingKey, domain: &[u8], data: &[u8], sig: &str) -> Result<()> {
    let sig = Signature::from_slice(&bytes::<64>(sig)?)?;
    key.verify(&[domain, b"\0", data].concat(), &sig)?;
    Ok(())
}
pub fn unsigned(v: &Value, key: &str) -> Result<(Vec<u8>, String)> {
    let mut obj = v.as_object().context("object")?.clone();
    let signature = obj.remove(key).context("missing signature")?;
    Ok((
        canon(&obj)?,
        signature.as_str().context("signature")?.to_string(),
    ))
}
pub fn fields(v: &Value, names: &[&str]) -> Result<()> {
    let obj = v.as_object().context("expected object")?;
    ensure!(
        obj.len() == names.len() && names.iter().all(|k| obj.contains_key(*k)),
        "unexpected keys"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn utf16_order_escaped_duplicates_and_decimal_boundaries() -> Result<()> {
        let v = parse(r#"{"\uE000":1,"🐦":"x","a":[true,null]}"#.as_bytes())?;
        assert_eq!(
            canon(&v)?,
            "{\"a\":[true,null],\"🐦\":\"x\",\"\u{e000}\":1}".as_bytes()
        );
        for bad in [
            r#"{"a":{"a":0,"\u0061":1}}"#,
            "4294967296",
            "-1",
            "2.3",
            "2.0",
            "-0",
            r#""\udc00""#,
        ] {
            assert!(parse(bad.as_bytes()).is_err());
        }
        for bad in ["00", "+1", "-1", " 0", "", "18446744073709551616"] {
            assert!(dec(bad).is_err());
        }
        assert_eq!(dec("18446744073709551615")?, u64::MAX);
        assert!(unb64("AQ==").is_err());
        Ok(())
    }
}
