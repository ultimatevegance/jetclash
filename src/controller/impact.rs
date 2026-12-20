//! On-demand connection evidence. The live table substitutes display names
//! and remote addresses; neither is a safe input to a rule-set comparison.
use super::{Controller, Method, Object, connection_port};
use anyhow::{Result, anyhow, ensure};
use serde::{Deserialize, Deserializer, de};
use std::{collections::HashSet, net::IpAddr};
use uuid::Uuid;

const LIMIT: usize = 4096;
const INVALID: &str = "无法核验连接快照 · Could not verify the connection snapshot";
const LARGE: &str =
    "活动连接超过 4096 条，请稍后重试 · More than 4096 active connections. Try again later.";

#[derive(Deserialize)]
pub(crate) struct Tracker {
    pub id: Uuid,
    pub start: Option<String>,
    #[serde(default, deserialize_with = "metadata")]
    pub metadata: Option<Metadata>,
    pub rule: Option<String>,
    #[serde(rename = "rulePayload")]
    pub payload: Option<String>,
    pub chains: Option<Vec<String>>,
    #[serde(rename = "providerChains")]
    pub provider_chains: Option<Vec<String>>,
}

// Deliberately skip credentials, source ports, transfer counters, and the
// remote endpoint. A dialer's remote endpoint can belong to the proxy.
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub(crate) struct Metadata {
    pub network: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub inbound_name: String,
    #[serde(deserialize_with = "port")]
    pub inbound_port: Option<u16>,
    pub host: String,
    pub sniff_host: String,
    #[serde(rename = "destinationIP", deserialize_with = "address")]
    pub destination: Option<IpAddr>,
    #[serde(rename = "destinationPort", deserialize_with = "port")]
    pub port: Option<u16>,
    #[serde(rename = "sourceIP", deserialize_with = "address")]
    pub source: Option<IpAddr>,
    pub process: String,
    pub process_path: String,
}

fn metadata<'de, D: Deserializer<'de>>(de: D) -> Result<Option<Metadata>, D::Error> {
    Ok(Option::<Object<Metadata>>::deserialize(de)?.map(|Object(value)| value))
}

fn address<'de, D: Deserializer<'de>>(de: D) -> Result<Option<IpAddr>, D::Error> {
    Ok(Option::<String>::deserialize(de)?.and_then(|s| s.parse().ok()))
}

fn port<'de, D: Deserializer<'de>>(de: D) -> Result<Option<u16>, D::Error> {
    Ok(connection_port(&serde_json::Value::deserialize(de)?).filter(|p| *p != 0))
}

#[derive(Deserialize)]
struct Table {
    #[serde(deserialize_with = "bounded")]
    connections: Vec<Tracker>,
}

fn bounded<'de, D: Deserializer<'de>>(de: D) -> Result<Vec<Tracker>, D::Error> {
    struct Rows;
    impl<'de> de::Visitor<'de> for Rows {
        type Value = Vec<Tracker>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a connection list or null")
        }

        fn visit_unit<E: de::Error>(self) -> Result<Vec<Tracker>, E> {
            Ok(Vec::new())
        }

        fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<Tracker>, A::Error> {
            let mut rows = Vec::new();
            while rows.len() < LIMIT {
                let Some(Object(row)) = seq.next_element()? else {
                    return Ok(rows);
                };
                rows.push(row);
            }
            // Leave a sentinel for the caller without allocating the rest
            // of a large table or accepting a partial snapshot.
            if let Some(Object(extra)) = seq.next_element()? {
                rows.push(extra);
                while seq.next_element::<de::IgnoredAny>()?.is_some() {}
            }
            Ok(rows)
        }
    }
    de.deserialize_any(Rows)
}

fn parse(bytes: &[u8]) -> Result<Vec<Tracker>> {
    let Object(Table { connections: rows }) =
        serde_json::from_slice(bytes).map_err(|_| anyhow!(INVALID))?;
    ensure!(rows.len() <= LIMIT, LARGE);
    let mut seen = HashSet::with_capacity(rows.len());
    ensure!(
        rows.iter()
            .all(|row| !row.id.is_nil() && seen.insert(row.id)),
        INVALID
    );
    Ok(rows)
}

impl Controller {
    pub(crate) fn rule_trackers(&self) -> Result<Vec<Tracker>> {
        let raw = self
            .request(Method::GET, "/connections", None)
            .map_err(|_| anyhow!(INVALID))?;
        parse(&raw)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn evidence_never_infers_a_rule_host_or_ip_from_the_dialer() -> Result<()> {
        let raw = json!({"connections": [
            {"id": Uuid::new_v4(), "metadata": {"remoteDestination": "192.0.2.1", "destinationPort": "443"}},
            {"id": Uuid::new_v4(), "metadata": {"host": "original.test", "sniffHost": "observed.test",
                "destinationIP": "2001:db8::1", "destinationPort": 8080, "sourceIP":"127.0.0.1"}}
        ]});
        let rows = parse(&serde_json::to_vec(&raw)?)?;
        let a = rows[0].metadata.as_ref().unwrap();
        assert!(a.host.is_empty() && a.sniff_host.is_empty() && a.destination.is_none());
        assert_eq!(a.port, Some(443));
        let b = rows[1].metadata.as_ref().unwrap();
        assert_eq!(b.host, "original.test");
        assert_eq!(b.sniff_host, "observed.test");
        assert_eq!(b.destination, Some("2001:db8::1".parse()?));
        assert_eq!(b.port, Some(8080));
        assert!(parse(br#"{"connections":null}"#)?.is_empty());
        Ok(())
    }

    #[test]
    fn evidence_requires_object_trackers_and_non_null_metadata_objects() -> Result<()> {
        let id = Uuid::new_v4();
        for row in [
            json!([id, null, null, null, null, null, null]),
            json!({"id":id,"metadata":[]}),
        ] {
            let raw = serde_json::to_vec(&json!({"connections":[row]}))?;
            assert_eq!(parse(&raw).err().unwrap().to_string(), INVALID);
        }
        let raw = json!({"connections":[{"id":id},{"id":Uuid::new_v4(),"metadata":null}]});
        let rows = parse(&serde_json::to_vec(&raw)?)?;
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|row| row.metadata.is_none()));
        Ok(())
    }

    #[test]
    fn evidence_rejects_partial_duplicate_oversized_or_unidentified_tables() -> Result<()> {
        let id = Uuid::new_v4();
        for raw in [
            String::from(r#"{"connections":[{"id":"sensitive.invalid"}]}"#),
            format!(r#"{{"connections":[{{"id":"{id}"}},{{"id":"{id}"}}]}}"#),
            format!(r#"{{"connections":[{{"id":"{}"}}]}}"#, Uuid::nil()),
            String::from(r#"{"connections":[],"connections":[]}"#),
            String::from(r#"{"connections":[{}]}"#),
            String::from("{}"),
            String::from(r#"{"connections":[]}{}"#),
        ] {
            assert_eq!(parse(raw.as_bytes()).err().unwrap().to_string(), INVALID);
        }
        let mut rows: Vec<_> = (0..LIMIT).map(|_| json!({"id":Uuid::new_v4()})).collect();
        let bytes = |rows: &[_]| serde_json::to_vec(&json!({"connections":rows}));
        assert_eq!(parse(&bytes(&rows)?)?.len(), LIMIT);
        rows.extend([json!({"id":id}), json!({"id":id})]);
        assert_eq!(parse(&bytes(&rows)?).err().unwrap().to_string(), LARGE);
        Ok(())
    }
}
