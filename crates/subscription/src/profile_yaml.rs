//! Shared with jetclash-enhance so applying edits doesn't require linking
//! the subscription HTTP client. Follow Mihomo's distinction between
//! loosely typed node maps and fields decoded directly as strings.
use serde::{
    Deserialize, Deserializer,
    de::{
        IgnoredAny, MapAccess, SeqAccess, Visitor,
        value::{MapAccessDeserializer, SeqAccessDeserializer},
    },
};
use serde_json::Value;
use serde_saphyr::{Error, Options, Spanned, from_str_with_options};
use std::collections::HashMap;

// The location pass is not a schema validator. Consume unexpected shapes
// locally, keeping sequence positions and the spans of valid siblings.
struct Shape<T, const SEQ: bool>(Option<T>);
type Mapping<T> = Shape<T, false>;
type Nodes = Shape<Vec<Mapping<Proxy>>, true>;

impl<'de, T: Deserialize<'de>, const SEQ: bool> Deserialize<'de> for Shape<T, SEQ> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(Self(None))
    }
}

impl<'de, T: Deserialize<'de>, const SEQ: bool> Visitor<'de> for Shape<T, SEQ> {
    type Value = Self;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a YAML value")
    }

    fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<Self, M::Error> {
        let d = MapAccessDeserializer::new(map);
        if SEQ {
            IgnoredAny::deserialize(d)?;
            Ok(self)
        } else {
            T::deserialize(d).map(|v| Self(Some(v)))
        }
    }

    fn visit_seq<S: SeqAccess<'de>>(self, seq: S) -> Result<Self, S::Error> {
        let d = SeqAccessDeserializer::new(seq);
        if SEQ {
            T::deserialize(d).map(|v| Self(Some(v)))
        } else {
            IgnoredAny::deserialize(d)?;
            Ok(self)
        }
    }

    fn visit_unit<E>(self) -> Result<Self, E> {
        Ok(self)
    }
    fn visit_bool<E>(self, _: bool) -> Result<Self, E> {
        Ok(self)
    }
    fn visit_i64<E>(self, _: i64) -> Result<Self, E> {
        Ok(self)
    }
    fn visit_u64<E>(self, _: u64) -> Result<Self, E> {
        Ok(self)
    }
    fn visit_f64<E>(self, _: f64) -> Result<Self, E> {
        Ok(self)
    }
    fn visit_str<E>(self, _: &str) -> Result<Self, E> {
        Ok(self)
    }
}

#[derive(Deserialize)]
struct Provider {
    payload: Option<Nodes>,
}

#[derive(Deserialize)]
struct Proxy {
    #[serde(rename = "reality-opts")]
    reality: Option<Mapping<Reality>>,
}

#[derive(Deserialize)]
struct Reality {
    #[serde(rename = "short-id")]
    id: Option<Spanned<IgnoredAny>>,
}

enum List {
    Bare,
    Section(String),
    Provider(String, String),
}

// Enhancement merges fold top-level names to ASCII lowercase. Remember the
// actual key for lookup, and keep nested names and edit commands case-sensitive.
struct Lists<const EDITS: bool>(Vec<(List, Vec<Mapping<Proxy>>)>);

impl<'de, const EDITS: bool> Deserialize<'de> for Lists<EDITS> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(Self(Vec::new()))
    }
}

impl<'de, const EDITS: bool> Visitor<'de> for Lists<EDITS> {
    type Value = Self;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a profile, proxy list or proxy edits")
    }

    fn visit_seq<S: SeqAccess<'de>>(mut self, seq: S) -> Result<Self, S::Error> {
        self.0.push((
            List::Bare,
            Vec::deserialize(SeqAccessDeserializer::new(seq))?,
        ));
        Ok(self)
    }

    fn visit_map<M: MapAccess<'de>>(mut self, mut map: M) -> Result<Self, M::Error> {
        while let Some(key) = map.next_key::<String>()? {
            if (EDITS && matches!(key.as_str(), "prepend" | "append"))
                || (!EDITS && key.eq_ignore_ascii_case("proxies"))
            {
                if let Some(nodes) = map.next_value::<Nodes>()?.0 {
                    self.0.push((List::Section(key), nodes));
                }
            } else if !EDITS && key.eq_ignore_ascii_case("proxy-providers") {
                let providers = map
                    .next_value::<Mapping<HashMap<String, Mapping<Provider>>>>()?
                    .0;
                for (name, provider) in providers.into_iter().flatten() {
                    if let Some(nodes) = provider.0.and_then(|p| p.payload).and_then(|n| n.0) {
                        self.0.push((List::Provider(key.clone(), name), nodes));
                    }
                }
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(self)
    }
}

#[path = "profile_strings.rs"]
mod strings;

pub(super) fn decode<const EDITS: bool>(text: &str, mut options: Options) -> Result<Value, Error> {
    // Mihomo decodes profiles through untyped YAML maps for proxy options.
    // In particular "on", "off", "NO" and "y" can be names or credentials.
    // Keep the original spelling in profiles, providers and enhancement edits.
    options.strict_booleans = true;
    // go-yaml resolves an unquoted 0123 in a map as the integer 83. A
    // quoted password remains text, as does a REALITY short ID below.
    options.legacy_octal_numbers = true;
    let mut value = decode_ids::<EDITS>(text, options.clone())?;
    if !EDITS {
        strings::restore(text, options, &mut value)?;
    }
    Ok(value)
}

fn decode_ids<const EDITS: bool>(text: &str, options: Options) -> Result<Value, Error> {
    if (!text.contains("short-id") && !text.contains('\\'))
        || serde_json::from_str::<IgnoredAny>(text).is_ok()
    {
        return from_str_with_options(text, options);
    }

    // Locate plain tokens even if they overflow f64. The actual value parse
    // below still enforces the original scalar checks and budgets.
    let mut locations = options.clone();
    locations.reject_non_finite_typeless_float = false;
    let mut patches = Vec::new();
    let mut overflow = Vec::new();
    let Ok(Lists(lists)) = from_str_with_options::<Lists<EDITS>>(text, locations) else {
        return from_str_with_options(text, options);
    };
    for (list, proxies) in lists {
        let mut ids = Vec::new();
        for (index, proxy) in proxies.into_iter().enumerate() {
            let Some(id) = proxy
                .0
                .and_then(|p| p.reality)
                .and_then(|r| r.0)
                .and_then(|r| r.id)
            else {
                continue;
            };
            let span = id.defined.span();
            if let (Some(offset), Some(len @ 1..=16)) = (span.byte_offset(), span.byte_len())
                && let Some(value) = text.get(offset as usize..(offset + len) as usize)
                && value.bytes().all(|b| b.is_ascii_hexdigit())
                && value.starts_with(|c: char| c.is_ascii_digit())
            {
                let infinite = value.parse::<f64>().is_ok_and(f64::is_infinite);
                ids.push((index, value, infinite));
                if id.referenced == id.defined && infinite {
                    overflow.push((offset as usize, value));
                }
            }
        }
        if !ids.is_empty() {
            patches.push((list, ids));
        }
    }
    // Only overflow requires quoting before parsing. An alias may refer to
    // an ordinary number elsewhere; never rewrite its definition for it.
    let mut quoted = String::new();
    let mut start = 0;
    overflow.sort_unstable();
    overflow.dedup();
    for &(offset, value) in &overflow {
        quoted.push_str(&text[start..offset]);
        quoted.push('\'');
        quoted.push_str(value);
        quoted.push('\'');
        start = offset + value.len();
    }
    let input = if start == 0 {
        text
    } else {
        quoted.push_str(&text[start..]);
        &quoted
    };
    let mut result: Value = from_str_with_options(input, options.clone())?;
    // Quoting an anchor also changes its aliases (including merged maps).
    // Vary only the quoted overflow tokens and require that all differences
    // disappear when we restore the targeted IDs. Never guess from alias names.
    let mut probe = if start != 0 && text.contains('*') {
        let mut probe = quoted;
        for (i, &(offset, _)) in overflow.iter().enumerate() {
            let pos = offset + 2 * i + 1;
            probe.replace_range(pos..pos + 1, "x");
        }
        Some(from_str_with_options::<Value>(&probe, options)?)
    } else {
        None
    };
    for (result, is_probe) in
        std::iter::once((&mut result, false)).chain(probe.iter_mut().map(|v| (v, true)))
    {
        for (list, ids) in &patches {
            let nodes = match list {
                List::Bare => Some(&mut *result),
                List::Section(key) => result.get_mut(key),
                List::Provider(key, name) => result
                    .get_mut(key)
                    .and_then(|v| v.get_mut(name))
                    .and_then(|v| v.get_mut("payload")),
            };
            let Some(nodes) = nodes.and_then(Value::as_array_mut) else {
                continue;
            };
            for &(index, value, infinite) in ids {
                if let Some(id) = nodes
                    .get_mut(index)
                    .and_then(|n| n.get_mut("reality-opts"))
                    .and_then(|r| r.get_mut("short-id"))
                    && (id.is_number() || (is_probe && infinite))
                {
                    *id = Value::String(value.into());
                }
            }
        }
    }
    if probe.is_some_and(|v| v != result) {
        return Err(serde::de::Error::custom("ambiguous REALITY alias"));
    }
    Ok(result)
}
