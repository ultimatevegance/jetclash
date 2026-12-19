//! Select only the connections of a retired private listener. Tracking a
//! destination or a proxy name could disconnect an unrelated application.
use super::*;
use serde::de::{self, DeserializeSeed, Visitor};
use std::{collections::HashSet, io::BufReader, time::Instant};

// The normal UI snapshot is limited to 16 MiB. Cleanup also has to work on
// larger tables without building a second copy of every connection.
const MAX_TABLE: u64 = MAX_RESPONSE * 4;
const MAX_MATCHES: usize = 4096;
const BUDGET: Duration = Duration::from_secs(3);

impl Controller {
    pub(crate) fn forwarded(
        &self,
        inbounds: &BTreeMap<String, u16>,
        timeout: Duration,
    ) -> Result<Vec<String>> {
        let mut body = checked_body(self.send(Method::GET, "/connections", None, timeout)?)?;
        let reader = body.with_config().limit(MAX_TABLE).reader();
        forwarded_ids(BufReader::new(reader), inbounds)
    }

    /// The serial owner has joined the previous forwarding thread. A 204
    /// alone is insufficient: Mihomo returns it for unknown IDs as well.
    pub(crate) fn close_forwarded(&self, inbounds: &BTreeMap<String, u16>) -> Result<()> {
        if inbounds.is_empty() {
            return Ok(());
        }
        let start = Instant::now();
        let remaining = || -> Result<Duration> {
            let left = BUDGET.saturating_sub(start.elapsed());
            ensure!(!left.is_zero(), "Controller request timed out");
            Ok(left)
        };
        let mut closed = HashSet::new();
        loop {
            let ids = self.forwarded(inbounds, remaining()?)?;
            if ids.is_empty() {
                return Ok(());
            }
            for id in ids {
                ensure!(
                    closed.len() < MAX_MATCHES && !closed.contains(&id),
                    "Unable to confirm forwarding cleanup"
                );
                self.close_with_timeout(Some(&id), remaining()?.min(Duration::from_millis(500)))?;
                closed.insert(id);
            }
        }
    }
}

#[derive(Deserialize)]
struct Row {
    id: String,
    metadata: Option<Inbound>,
}

#[derive(Deserialize)]
struct Inbound {
    #[serde(rename = "type")]
    kind: Option<String>,
    #[serde(rename = "inboundName")]
    name: Option<String>,
    #[serde(rename = "inboundIP")]
    ip: Option<String>,
    #[serde(default, rename = "inboundPort")]
    port: Value,
}

struct Table<'a>(&'a BTreeMap<String, u16>);
struct Rows<'a>(&'a BTreeMap<String, u16>);

impl<'de> Visitor<'de> for Table<'_> {
    type Value = Vec<String>;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a controller connection snapshot")
    }

    fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut ids = None;
        while let Some(key) = map.next_key::<String>()? {
            if key == "connections" {
                if ids.is_some() {
                    return Err(de::Error::duplicate_field("connections"));
                }
                ids = Some(map.next_value_seed(Rows(self.0))?);
            } else {
                map.next_value::<de::IgnoredAny>()?;
            }
        }
        ids.ok_or_else(|| de::Error::missing_field("connections"))
    }
}

impl<'de> DeserializeSeed<'de> for Rows<'_> {
    type Value = Vec<String>;

    fn deserialize<D: de::Deserializer<'de>>(self, de: D) -> Result<Self::Value, D::Error> {
        de.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Rows<'_> {
    type Value = Vec<String>;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a connection array or null")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        // A nil Go slice is encoded as null, including on a fresh startup.
        Ok(Vec::new())
    }

    fn visit_seq<A: de::SeqAccess<'de>>(self, mut rows: A) -> Result<Self::Value, A::Error> {
        let mut ids = Vec::new();
        while let Some(row) = rows.next_element::<Row>()? {
            if let Some(m) = row.metadata
                && let Some(port) = m.name.as_ref().and_then(|name| self.0.get(name))
                && m.kind.is_some_and(|s| s.eq_ignore_ascii_case("vless"))
                && m.ip.as_deref() == Some("127.0.0.1")
                && connection_port(&m.port) == Some(*port)
                && uuid::Uuid::try_parse(&row.id).is_ok_and(|id| id.to_string() == row.id)
            {
                if ids.len() >= MAX_MATCHES {
                    return Err(de::Error::custom("Too many forwarding trackers"));
                }
                ids.push(row.id);
            }
        }
        Ok(ids)
    }
}

pub(super) fn forwarded_ids(
    reader: impl std::io::Read,
    inbounds: &BTreeMap<String, u16>,
) -> Result<Vec<String>> {
    let mut de = serde_json::Deserializer::from_reader(reader);
    // Never issue a partial batch or echo a controller payload on failure.
    de::Deserializer::deserialize_map(&mut de, Table(inbounds))
        .and_then(|ids| de.end().map(|()| ids))
        .map_err(|_| anyhow!("Invalid, incomplete or oversized controller connection table"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forwarding_cleanup_scans_large_tables_and_rejects_partial_results() -> Result<()> {
        let expected = BTreeMap::from([("owned".into(), 31234)]);
        let id = "9a3d2cc8-4778-4d6b-80c4-8746db276d13";
        let row = json!({"id":id,"metadata":{"type":"Vless","inboundName":"owned",
            "inboundPort":31234,"inboundIP":"127.0.0.1"}})
        .to_string();
        let ordinary = format!(
            r#"{{"id":"other","metadata":{{"host":"{}"}}}},"#,
            "x".repeat(1024)
        );
        let large = format!(
            r#"{{"connections":[{}{row}],"other":null}}"#,
            ordinary.repeat(MAX_RESPONSE as usize / ordinary.len() + 1),
        );
        let parse = |raw: &str, limit| {
            let mut body = ureq::Body::builder().data(raw.as_bytes());
            let reader = body.with_config().limit(limit).reader();
            forwarded_ids(BufReader::new(reader), &expected)
        };
        assert_eq!(parse(&large, MAX_TABLE)?, [id]);
        assert!(parse(&large, large.len() as u64 - 1).is_err());
        let excess = format!(
            r#"{{"connections":[{}{row}]}}"#,
            format!("{row},").repeat(MAX_MATCHES)
        );
        let err = parse(&excess, MAX_TABLE).unwrap_err();
        assert!(!format!("{err:#}").contains(id));
        Ok(())
    }
}
