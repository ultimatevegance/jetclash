//! go-yaml decodes a scalar into a string field using its original spelling.
//! Only run the source-location pass when a generic parse would change a
//! typed string. This avoids re-reading ordinary profiles and leaves quoted
//! strings, nulls and unrelated metadata (including anchors) untouched.
use super::{IgnoredAny, MapAccess, Mapping, Shape, Spanned, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use serde_saphyr::{Error, Options, from_str_with_options};

type Token = Spanned<IgnoredAny>;

#[derive(Clone, Copy)]
enum Kind {
    Scalar,
    List,
    Dns,
    Filter,
}

fn field(level: u8, key: &str) -> Option<Kind> {
    // Top-level section names are folded by the enhancement pipeline.
    // Local DNS settings also accept a section body without the dns: key.
    if level == 0 {
        if key.eq_ignore_ascii_case("dns") {
            return Some(Kind::Dns);
        }
        if key.eq_ignore_ascii_case("global-ua")
            || key.eq_ignore_ascii_case("global-client-fingerprint")
        {
            return Some(Kind::Scalar);
        }
    }
    match (level, key) {
        (
            0 | 1,
            "nameserver"
            | "fallback"
            | "default-nameserver"
            | "fake-ip-filter"
            | "proxy-server-nameserver"
            | "direct-nameserver",
        ) => Some(Kind::List),
        (0 | 1, "fallback-filter") => Some(Kind::Filter),
        (2, "geoip-code") => Some(Kind::Scalar),
        (2, "domain" | "geosite" | "ipcidr") => Some(Kind::List),
        _ => None,
    }
}

fn converted(v: &Value) -> bool {
    v.is_boolean() || v.is_number()
}

fn needs_source(level: u8, value: &Value) -> bool {
    value.as_object().is_some_and(|map| {
        map.iter().any(|(key, v)| match field(level, key) {
            Some(Kind::Scalar) => converted(v),
            Some(Kind::List) => v.as_array().is_some_and(|a| a.iter().any(converted)),
            Some(Kind::Dns) => needs_source(1, v),
            Some(Kind::Filter) => needs_source(2, v),
            None => false,
        })
    })
}

enum Source {
    Scalar(Token),
    List(Vec<Token>),
    Section(Vec<(String, Source)>),
}

struct Fields<const LEVEL: u8>(Vec<(String, Source)>);

impl<'de, const LEVEL: u8> Deserialize<'de> for Fields<LEVEL> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_map(Self(Vec::new()))
    }
}

impl<'de, const LEVEL: u8> Visitor<'de> for Fields<LEVEL> {
    type Value = Self;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a settings mapping")
    }

    fn visit_map<M: MapAccess<'de>>(mut self, mut map: M) -> Result<Self, M::Error> {
        while let Some(key) = map.next_key::<String>()? {
            let source = match field(LEVEL, &key) {
                Some(Kind::Scalar) => Some(Source::Scalar(map.next_value()?)),
                Some(Kind::List) => map
                    .next_value::<Shape<Vec<Token>, true>>()?
                    .0
                    .map(Source::List),
                Some(Kind::Dns) => map
                    .next_value::<Mapping<Fields<1>>>()?
                    .0
                    .map(|s| Source::Section(s.0)),
                Some(Kind::Filter) => map
                    .next_value::<Mapping<Fields<2>>>()?
                    .0
                    .map(|s| Source::Section(s.0)),
                None => {
                    map.next_value::<IgnoredAny>()?;
                    None
                }
            };
            if let Some(source) = source {
                self.0.push((key, source));
            }
        }
        Ok(self)
    }
}

fn restore_token(text: &str, token: Token, value: &mut Value) -> Result<(), Error> {
    if converted(value) {
        let span = token.defined.span();
        let source = span
            .byte_offset()
            .zip(span.byte_len())
            .and_then(|(offset, len)| text.get(offset as usize..offset.checked_add(len)? as usize))
            .filter(|s| !s.is_empty() && !s.contains(char::is_whitespace))
            .ok_or_else(|| serde::de::Error::custom("invalid scalar location"))?;
        *value = Value::String(source.to_owned());
    }
    Ok(())
}

fn apply(text: &str, fields: Vec<(String, Source)>, root: &mut Value) -> Result<(), Error> {
    for (key, source) in fields {
        let Some(value) = root.get_mut(&key) else {
            continue;
        };
        match source {
            Source::Scalar(token) => restore_token(text, token, value)?,
            Source::List(tokens) => {
                if let Some(items) = value.as_array_mut() {
                    for (token, item) in tokens.into_iter().zip(items) {
                        restore_token(text, token, item)?;
                    }
                }
            }
            Source::Section(fields) => apply(text, fields, value)?,
        }
    }
    Ok(())
}

pub(super) fn restore(text: &str, mut options: Options, root: &mut Value) -> Result<(), Error> {
    if needs_source(0, root) {
        // The primary parse already checked the original scalar budget and
        // rejected non-finite numbers outside valid REALITY IDs.
        options.reject_non_finite_typeless_float = false;
        let Fields(fields) = from_str_with_options::<Fields<0>>(text, options)?;
        apply(text, fields, root)?;
        if needs_source(0, root) {
            return Err(serde::de::Error::custom("unresolved typed scalar"));
        }
    }
    Ok(())
}
