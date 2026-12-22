//! Blocking client for a local controller or an authenticated service session.
mod forwarding;
pub(crate) mod impact;
mod rule_table;
mod selection;
pub use rule_table::{RuleTable, RuleView};

use std::{collections::BTreeMap, time::Duration};

use anyhow::{Result, anyhow, ensure};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde::{
    Deserialize,
    de::{self, DeserializeOwned},
};
use serde_json::{Value, json};
use ureq::http::{HeaderValue, Method, Request, Response, StatusCode, header};
use url::form_urlencoded;

const MAX_RESPONSE: u64 = 16 * 1024 * 1024;
// Short inline YAML rules expand into JSON objects with per-rule statistics.
const MAX_RULES_RESPONSE: u64 = 32 * MAX_RESPONSE;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(8);
const UPDATE_TIMEOUT: Duration = Duration::from_secs(65);

// Derived structs also accept positional arrays. Require named fields while
// still streaming each map directly into its typed deserializer.
struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        struct Fields<T>(std::marker::PhantomData<T>);

        impl<'de, T: Deserialize<'de>> de::Visitor<'de> for Fields<T> {
            type Value = Object<T>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object")
            }

            fn visit_map<A: de::MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                T::deserialize(de::value::MapAccessDeserializer::new(map)).map(Object)
            }
        }

        de.deserialize_map(Fields(std::marker::PhantomData))
    }
}

#[derive(Clone)]
pub struct Controller {
    #[cfg(any(target_os = "macos", windows))]
    service: Option<jetclash_tun::hosted::Access>,
    agent: ureq::Agent,
    port: u16,
    authorization: Option<HeaderValue>,
}

#[derive(Clone, Debug, Default)]
pub struct Group {
    pub name: String,
    pub kind: String,
    pub now: String,
    pub nodes: Vec<Node>,
    pub selectable: bool,
    pub pinned: bool,
    pub hidden: bool,
    pub icon: Option<String>,
    pub test_url: Option<String>,
}

pub(crate) fn is_selector(kind: &str) -> bool {
    kind.eq_ignore_ascii_case("select") || kind.eq_ignore_ascii_case("selector")
}

impl Group {
    pub fn same_delay_source(&self, other: &Self) -> bool {
        self.name == other.name
            && self.kind == other.kind
            && self.test_url == other.test_url
            && self
                .nodes
                .iter()
                .map(|n| (&n.name, &n.kind))
                .eq(other.nodes.iter().map(|n| (&n.name, &n.kind)))
    }

    pub fn latency_url<'a>(&'a self, state: &'a crate::data::State) -> &'a str {
        state
            .active()
            .group_test_urls
            .get(&self.name)
            .map(String::as_str)
            .or(self.test_url.as_deref())
            .unwrap_or(&state.preferences.test_url)
    }

    pub fn record_selection(&mut self, node: Option<String>) {
        self.pinned = node.is_some();
        // After unpinning only a fresh controller snapshot knows the target.
        self.now = node.unwrap_or_default();
    }
}

#[derive(Clone, Debug, Default)]
pub struct Node {
    pub name: String,
    pub kind: String,
    pub delay: Option<u64>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct Connections {
    #[serde(rename = "uploadTotal", alias = "upload", alias = "upload_total")]
    pub upload: u64,
    #[serde(rename = "downloadTotal", alias = "download", alias = "download_total")]
    pub download: u64,
    #[serde(rename = "connections", deserialize_with = "connection_list")]
    pub items: Vec<Connection>,
    pub memory: Option<u64>,
}

#[derive(Clone, Default, Deserialize)]
#[serde(from = "Tracker")]
pub struct Connection {
    pub id: String,
    pub host: String,
    pub host_reported: bool,
    pub sniff_host: Option<Box<str>>,
    pub ip_reported: bool,
    pub network: String,
    pub kind: String,
    pub source: String,
    pub destination: String,
    pub destination_port: Option<u16>,
    pub rule: String,
    pub rule_payload: String,
    pub chains: Vec<String>,
    pub process: String,
    pub process_path: String,
    pub upload: u64,
    pub download: u64,
    pub start: String,
}

impl std::fmt::Debug for Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connection")
            .field("upload", &self.upload)
            .field("download", &self.download)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct Rule {
    #[serde(rename = "type", alias = "kind")]
    pub kind: String,
    #[serde(default)]
    pub payload: String,
    #[serde(rename = "proxy", alias = "target")]
    pub target: String,
}

#[derive(Clone, Debug, Default)]
pub struct Provider {
    pub name: String,
    pub kind: String,
    pub rules: bool,
    pub count: usize,
    pub updated: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct LiveConfig {
    pub mixed_port: u16,
    pub mode: String,
    pub allow_lan: bool,
    pub log_level: String,
    #[serde(default)]
    pub interface_name: Option<String>,
    #[serde(default)]
    pub tun: Value,
}

impl LiveConfig {
    /// A missing field is not evidence that the virtual adapter is down.
    pub fn tun_enabled(&self) -> Option<bool> {
        self.tun.get("enable")?.as_bool()
    }
}

impl Controller {
    pub fn new(port: u16, secret: &str) -> Self {
        let agent = ureq::Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_connect(Some(Duration::from_secs(1)))
            .timeout_global(Some(REQUEST_TIMEOUT))
            .build()
            .into();
        let authorization =
            HeaderValue::from_str(&format!("Bearer {secret}"))
                .ok()
                .map(|mut value| {
                    value.set_sensitive(true);
                    value
                });
        Self {
            #[cfg(any(target_os = "macos", windows))]
            service: None,
            agent,
            port,
            authorization,
        }
    }

    #[cfg(any(target_os = "macos", windows))]
    pub(crate) fn hosted(access: jetclash_tun::hosted::Access) -> Self {
        Self {
            service: Some(access),
            authorization: None,
            ..Self::new(0, "")
        }
    }

    #[cfg(any(target_os = "macos", windows))]
    pub(crate) fn reload_hosted(&self, document: Value) -> Result<()> {
        self.service
            .as_ref()
            .ok_or_else(|| anyhow!("Missing service session"))?
            .reload(document)
            .map_err(|_| anyhow!("Service configuration reload failed"))
    }

    // Never propagate transport, JSON or server error text: it can contain a
    // subscription URL, the latency test query, or authentication material.
    fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        timeout: Duration,
    ) -> Result<Response<ureq::Body>> {
        self.send_inner(method, path, body, timeout, false)
    }

    fn send_inner(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        timeout: Duration,
        allow_no_content: bool,
    ) -> Result<Response<ureq::Body>> {
        #[cfg(any(target_os = "macos", windows))]
        if let Some(service) = &self.service {
            return service
                .request(method.as_str(), path, body, timeout)
                .map_err(|_| anyhow!("Service controller unavailable"));
        }
        let auth = self
            .authorization
            .as_ref()
            .ok_or_else(|| anyhow!("Invalid controller credentials"))?;
        let is_get = method == Method::GET;
        let mut builder = Request::builder()
            .method(method)
            .uri(format!("http://127.0.0.1:{}{path}", self.port))
            .header(header::AUTHORIZATION, auth)
            .header(header::ACCEPT, "application/json");
        let payload = if let Some(body) = body {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            body.to_string()
        } else {
            String::new()
        };
        let request = builder
            .body(payload.as_bytes())
            .map_err(|_| anyhow!("Invalid controller request"))?;
        let request = self
            .agent
            .configure_request(request)
            .timeout_global(Some(timeout))
            .build();
        let response = self.agent.run(request).map_err(|err| match err {
            ureq::Error::Timeout(_) => anyhow!("Controller request timed out"),
            _ => anyhow!("Controller unavailable"),
        })?;
        // A partial representation can itself be valid JSON. Preserve the
        // usual status diagnostics for errors and allow 204 for mutations
        // and no-content healthcheck endpoints.
        if is_get && response.status().is_success() {
            let valid_status = response.status() == StatusCode::OK
                || (allow_no_content && response.status() == StatusCode::NO_CONTENT);
            ensure!(
                valid_status && !response.headers().contains_key(header::CONTENT_RANGE),
                "Incomplete controller response"
            );
        }
        Ok(response)
    }

    fn request(&self, method: Method, path: &str, body: Option<Value>) -> Result<Vec<u8>> {
        read_response(self.send(method, path, body, REQUEST_TIMEOUT)?)
    }

    fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        self.get_with_timeout(path, REQUEST_TIMEOUT)
    }

    fn get_with_timeout<T: DeserializeOwned>(&self, path: &str, timeout: Duration) -> Result<T> {
        let bytes = read_response(self.send(Method::GET, path, None, timeout)?)?;
        serde_json::from_slice::<Object<T>>(&bytes)
            .map(|Object(value)| value)
            .map_err(|_| anyhow!("Invalid controller response"))
    }

    pub fn version(&self) -> Result<String> {
        #[derive(Deserialize)]
        struct Version {
            version: String,
        }
        let result = self.get::<Version>("/version")?;
        ensure!(
            !result.version.trim().is_empty(),
            "Empty controller version"
        );
        Ok(result.version)
    }

    pub fn config(&self) -> Result<LiveConfig> {
        self.get("/configs")
    }

    pub(crate) fn tunnel_config(&self) -> Result<LiveConfig> {
        // Bound heartbeats independently of long-running provider operations.
        self.get_with_timeout("/configs", Duration::from_secs(2))
    }

    pub fn mode(&self) -> Result<String> {
        Ok(self.config()?.mode.to_ascii_lowercase())
    }

    pub fn set_mode(&self, mode: &str) -> Result<()> {
        let mode = mode.to_ascii_lowercase();
        ensure!(
            matches!(mode.as_str(), "rule" | "global" | "direct"),
            "Invalid routing mode"
        );
        self.request(Method::PATCH, "/configs", Some(json!({"mode": mode})))?;
        Ok(())
    }

    pub fn reload(&self, yaml: &str) -> Result<()> {
        ensure!(!yaml.trim().is_empty(), "Empty configuration payload");
        read_response(self.send(
            Method::PUT,
            "/configs",
            Some(json!({"payload": yaml})),
            UPDATE_TIMEOUT,
        )?)?;
        Ok(())
    }

    pub fn set_log_level(&self, level: &str) -> Result<()> {
        let level = level.to_ascii_lowercase();
        let level = match level.as_str() {
            "warn" => "warning",
            "off" => "silent",
            "trace" | "debug" | "info" | "warning" | "error" | "silent" => &level,
            _ => return Err(anyhow!("Invalid log level")),
        };
        self.request(Method::PATCH, "/configs", Some(json!({"log-level": level})))?;
        Ok(())
    }

    pub fn update_geo(&self) -> Result<()> {
        #[cfg(any(target_os = "macos", windows))]
        ensure!(
            self.service.is_none(),
            msgid!("Turn off TUN before updating GeoData.")
        );
        let mut response = self.send(Method::POST, "/configs/geo", None, UPDATE_TIMEOUT)?;
        if matches!(
            response.status(),
            StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
        ) {
            response = self.send(Method::POST, "/upgrade/geo", None, UPDATE_TIMEOUT)?;
        }
        let bytes = read_response(response)?;
        if !bytes.is_empty() {
            let result: Value =
                serde_json::from_slice(&bytes).map_err(|_| anyhow!("Invalid GeoData response"))?;
            ensure!(result["updated"] != false, "No GeoData source configured");
        }
        Ok(())
    }

    pub fn flush_dns(&self) -> Result<()> {
        self.request(Method::POST, "/cache/dns/flush", None)?;
        Ok(())
    }

    pub fn memory(&self) -> Result<u64> {
        let mut body = checked_body(self.send(Method::GET, "/memory", None, REQUEST_TIMEOUT)?)?;
        let reader = body.with_config().limit(64 * 1024).reader();
        memory_sample(std::io::BufReader::new(reader))
    }

    pub fn proxies(&self) -> Result<Vec<Group>> {
        let mut snapshot = self.get::<Proxies>("/proxies")?;
        // A provider refresh can leave the static registry incomplete.
        if snapshot.missing_members()
            && let Ok(extra) = self.get::<Providers>(provider_path(false))
        {
            snapshot.add_members(extra);
        }
        Ok(snapshot.groups())
    }

    pub fn select(&self, group: &str, name: &str) -> Result<()> {
        let path = format!("/proxies/{}", segment(group)?);
        self.request(Method::PUT, &path, Some(json!({"name": name})))?;
        Ok(())
    }

    pub fn unpin(&self, group: &str) -> Result<()> {
        let path = format!("/proxies/{}", segment(group)?);
        self.request(Method::DELETE, &path, None)?;
        Ok(())
    }

    pub fn delay(&self, name: &str, url: &str) -> Result<u64> {
        self.delay_with_timeout(name, url, 5000)
    }

    pub fn delay_with_timeout(&self, name: &str, url: &str, timeout_ms: u64) -> Result<u64> {
        crate::data::validate_test_url(url)?;
        #[derive(Deserialize)]
        struct Latency {
            #[serde(alias = "latency")]
            delay: u64,
        }
        // Mihomo parses timeout as a signed 16-bit millisecond count.
        ensure!(
            (1..=32767).contains(&timeout_ms),
            "Delay timeout must be 1–32767 ms"
        );
        let query = form_urlencoded::Serializer::new(String::new())
            .append_pair("url", url)
            .append_pair("timeout", &timeout_ms.to_string())
            .finish();
        let path = format!("/proxies/{}/delay?{query}", segment(name)?);
        let timeout = Duration::from_millis(timeout_ms + 2000);
        let bytes = read_response(self.send(Method::GET, &path, None, timeout)?)?;
        let result: Latency =
            serde_json::from_slice(&bytes).map_err(|_| anyhow!("Invalid delay response"))?;
        Ok(result.delay)
    }

    pub fn connections(&self) -> Result<Connections> {
        self.get("/connections")
    }

    pub fn close(&self, id: Option<&str>) -> Result<()> {
        self.close_with_timeout(id, REQUEST_TIMEOUT)
    }

    pub(crate) fn close_with_timeout(&self, id: Option<&str>, timeout: Duration) -> Result<()> {
        let path = match id {
            Some(id) => format!("/connections/{}", segment(id)?),
            None => "/connections".to_owned(),
        };
        read_response(self.send(Method::DELETE, &path, None, timeout)?)?;
        Ok(())
    }

    fn rule_table<T: DeserializeOwned>(&self) -> Result<T> {
        let body = checked_body(self.send(Method::GET, "/rules", None, UPDATE_TIMEOUT)?)?;
        read_rule_table(body, MAX_RULES_RESPONSE)
    }

    pub fn rules(&self) -> Result<RuleTable> {
        self.rule_table()
    }

    pub(crate) fn managed_rules(&self) -> Result<Vec<(usize, Rule)>> {
        Ok(self.rule_table::<ManagedRules>()?.0)
    }

    pub fn providers(&self) -> Result<Vec<Provider>> {
        let mut result = Vec::new();
        for rules in [false, true] {
            let response = self.get::<Providers>(provider_path(rules))?;
            result.extend(response.providers.into_iter().map(|(name, Object(p))| {
                Provider {
                    name,
                    kind: p.vehicle_type.unwrap_or(p.kind),
                    rules,
                    count: p
                        .rule_count
                        .or(p.proxy_count)
                        .unwrap_or_else(|| p.proxies.map_or(0, |v| v.len())),
                    updated: p
                        .updated_at
                        .filter(|date| !date.starts_with("0001-01-01T"))
                        .unwrap_or_default(),
                }
            }));
        }
        Ok(result)
    }

    pub(crate) fn rule_counts(&self) -> Result<BTreeMap<String, usize>> {
        self.get::<Providers>(provider_path(true))?.rule_counts()
    }

    #[cfg(any(target_os = "macos", windows))]
    pub(crate) fn inline_proxy_providers(&self) -> Result<InlineProviders> {
        self.get::<Providers<Object<InlineNode>>>(provider_path(false))?
            .inline()
    }

    pub fn update_provider(&self, name: &str, rules: bool) -> Result<()> {
        let path = format!("{}/{}", provider_path(rules), segment(name)?);
        read_response(self.send(Method::PUT, &path, None, UPDATE_TIMEOUT)?)?;
        Ok(())
    }

    pub fn healthcheck_proxy_provider(&self, name: &str) -> Result<()> {
        self.healthcheck_proxy_provider_with_options(name, None, None)
    }

    pub fn healthcheck_proxy_provider_with_options(
        &self,
        name: &str,
        url: Option<&str>,
        timeout_ms: Option<u64>,
    ) -> Result<()> {
        let mut query = form_urlencoded::Serializer::new(String::new());
        if let Some(url) = url {
            crate::data::validate_test_url(url)?;
            query.append_pair("url", url);
        }
        let timeout = match timeout_ms {
            Some(ms) => {
                // Mihomo parses timeout as a signed 16-bit millisecond count.
                ensure!(
                    (1..=32767).contains(&ms),
                    "Delay timeout must be 1–32767 ms"
                );
                query.append_pair("timeout", &ms.to_string());
                Duration::from_millis(ms.saturating_add(2000)).min(UPDATE_TIMEOUT)
            }
            None => UPDATE_TIMEOUT,
        };
        let query = query.finish();
        let path = if query.is_empty() {
            format!("{}/{}/healthcheck", provider_path(false), segment(name)?)
        } else {
            format!(
                "{}/{}/healthcheck?{query}",
                provider_path(false),
                segment(name)?
            )
        };
        read_response(self.send_inner(Method::GET, &path, None, timeout, true)?)?;
        Ok(())
    }
}

fn checked_body(response: Response<ureq::Body>) -> Result<ureq::Body> {
    let status = response.status();
    let message = match status.as_u16() {
        401 | 403 => "Controller authorization failed",
        404 | 405 | 501 => "Controller resource or operation unavailable",
        400 | 422 => "Controller rejected request",
        408 | 504 => "Controller request timed out",
        _ => "Controller returned",
    };
    ensure!(status.is_success(), "{message} HTTP {}", status.as_u16());
    Ok(response.into_body())
}

fn read_response(response: Response<ureq::Body>) -> Result<Vec<u8>> {
    checked_body(response)?
        .with_config()
        .limit(MAX_RESPONSE)
        .read_to_vec()
        .map_err(|_| anyhow!("Controller response incomplete or too large"))
}

fn read_rule_table<T: DeserializeOwned>(mut body: ureq::Body, limit: u64) -> Result<T> {
    #[derive(Deserialize)]
    struct Table<T> {
        rules: T,
    }
    let reader = body.with_config().limit(limit).reader();
    serde_json::from_reader::<_, Object<Table<T>>>(std::io::BufReader::new(reader))
        .map(|Object(table)| table.rules)
        .map_err(|_| anyhow!("Invalid, incomplete or oversized controller rule table"))
}

struct ManagedRules(Vec<(usize, Rule)>);

impl<'de> Deserialize<'de> for ManagedRules {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        de.deserialize_seq(ManagedRules(Vec::new()))
    }
}

impl<'de> serde::de::Visitor<'de> for ManagedRules {
    type Value = Self;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a controller rule array")
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(mut self, mut rows: A) -> Result<Self, A::Error> {
        #[derive(Deserialize)]
        struct Extra {
            #[serde(default)]
            disabled: bool,
        }
        #[derive(Deserialize)]
        struct Row {
            #[serde(rename = "type", alias = "kind")]
            kind: String,
            #[serde(default)]
            payload: String,
            #[serde(rename = "proxy", alias = "target")]
            target: String,
            #[serde(default)]
            disabled: bool,
            extra: Option<Object<Extra>>,
        }

        let mut index = 0;
        while let Some(Object(row)) = rows.next_element::<Object<Row>>()? {
            if row.kind.eq_ignore_ascii_case("RuleSet") && crate::rules::managed(&row.payload) {
                if row.disabled
                    || row.extra.is_some_and(|Object(extra)| extra.disabled)
                    || self.0.len() >= crate::rules::CATALOG.len()
                {
                    return Err(serde::de::Error::custom("Invalid managed rule"));
                }
                self.0.push((
                    index,
                    Rule {
                        kind: row.kind,
                        payload: row.payload,
                        target: row.target,
                    },
                ));
            }
            index += 1;
        }
        Ok(self)
    }
}

fn memory_sample(reader: impl std::io::Read) -> Result<u64> {
    #[derive(Deserialize)]
    struct Sample {
        #[serde(alias = "inUse", alias = "memory")]
        inuse: u64,
    }
    // Mihomo streams newline-delimited JSON starting with a synthetic zero.
    // Never wait for EOF on a live stream.
    let mut samples = serde_json::Deserializer::from_reader(reader).into_iter::<Sample>();
    let invalid = || anyhow!("Invalid controller memory response");
    let first = samples.next().ok_or_else(invalid)?.map_err(|_| invalid())?;
    if first.inuse == 0
        && let Some(next) = samples.next()
    {
        return Ok(next.map_err(|_| invalid())?.inuse);
    }
    Ok(first.inuse)
}

fn provider_path(rules: bool) -> &'static str {
    if rules {
        "/providers/rules"
    } else {
        "/providers/proxies"
    }
}

fn segment(name: &str) -> Result<String> {
    // An empty or normalized-away ID must never turn DELETE into close-all.
    ensure!(
        !matches!(name, "" | "." | ".."),
        "Invalid controller resource name"
    );
    // Mihomo's connection handler looks up the raw chi path parameter and
    // still returns 204 for an unknown ID. Keep UUID hyphens and other RFC
    // 3986 unreserved bytes literal; an escaped "-" can silently miss a flow.
    const ENCODE: &percent_encoding::AsciiSet = &NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'_')
        .remove(b'.')
        .remove(b'~');
    Ok(utf8_percent_encode(name, ENCODE).to_string())
}

#[derive(Deserialize)]
struct Providers<T = Proxy> {
    providers: BTreeMap<String, Object<ProviderInfo<T>>>,
}

// Only the pinned core's inline snapshots need instance IDs. Avoid retaining
// history, group members and per-test results for every node on this path.
#[cfg(any(target_os = "macos", windows))]
#[derive(Deserialize)]
struct InlineNode {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    id: Option<uuid::Uuid>,
    all: Option<de::IgnoredAny>,
}

#[cfg(any(target_os = "macos", windows))]
#[derive(Default)]
pub(crate) struct InlineProviders {
    pub names: BTreeMap<String, Vec<String>>,
    pub ids: std::collections::HashSet<uuid::Uuid>,
}

#[cfg(any(target_os = "macos", windows))]
impl Providers<Object<InlineNode>> {
    fn inline(self) -> Result<InlineProviders> {
        const INVALID: &str = "Invalid provider snapshot";
        let mut result = InlineProviders::default();
        for (name, Object(provider)) in self.providers {
            if !provider
                .vehicle_type
                .is_some_and(|v| v.eq_ignore_ascii_case("inline"))
            {
                continue;
            }
            let nodes = provider.proxies.unwrap_or_default();
            ensure!(!nodes.is_empty(), INVALID);
            let mut names = Vec::with_capacity(nodes.len());
            for Object(node) in nodes {
                ensure!(
                    !node.name.is_empty()
                        && !node.kind.is_empty()
                        && node.all.is_none()
                        && node.id.is_some_and(|id| id.get_version_num() == 4
                            && id.get_variant() == uuid::Variant::RFC4122
                            && result.ids.insert(id)),
                    INVALID
                );
                names.push(node.name);
            }
            result.names.insert(name, names);
        }
        Ok(result)
    }
}

impl Providers {
    fn rule_counts(self) -> Result<BTreeMap<String, usize>> {
        let mut counts = BTreeMap::new();
        for (name, Object(info)) in self.providers {
            if let Some(count) = info.rule_count {
                counts.insert(name, count);
            } else {
                ensure!(!crate::rules::managed(&name), "Missing managed rule count");
            }
        }
        Ok(counts)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProviderInfo<T> {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(alias = "vehicle_type", alias = "vehicle-type")]
    vehicle_type: Option<String>,
    #[serde(alias = "rule_count")]
    rule_count: Option<usize>,
    #[serde(alias = "proxy_count", alias = "count")]
    proxy_count: Option<usize>,
    proxies: Option<Vec<T>>,
    #[serde(alias = "updated_at", alias = "updated")]
    updated_at: Option<String>,
}

#[derive(Deserialize)]
struct Proxies {
    proxies: BTreeMap<String, Proxy>,
}

#[derive(Deserialize)]
struct Proxy {
    #[serde(default)]
    name: String,
    #[serde(rename = "type", alias = "kind", default)]
    kind: String,
    all: Option<Vec<String>>,
    #[serde(skip)]
    membership_count: usize,
    // Mihomo exposes this field (including an empty string) on groups
    // supporting manual overrides.
    fixed: Option<String>,
    #[serde(default)]
    hidden: bool,
    icon: Option<String>,
    #[serde(
        default,
        rename = "testUrl",
        alias = "testURL",
        alias = "test_url",
        alias = "test-url",
        alias = "url"
    )]
    test_url: Value,
    now: Option<String>,
    history: Option<Vec<Measurement>>,
    delay: Option<u64>,
}

#[derive(Deserialize)]
struct Measurement {
    delay: Option<u64>,
}

impl Proxies {
    fn missing_members(&self) -> bool {
        self.proxies
            .values()
            .filter_map(|p| p.all.as_ref())
            .flatten()
            .any(|name| !self.proxies.contains_key(name))
    }

    fn add_members(&mut self, extra: Providers) {
        for mut proxy in extra
            .providers
            .into_values()
            .filter_map(|Object(p)| p.proxies)
            .flatten()
        {
            if !proxy.name.is_empty() && proxy.all.is_none() {
                self.proxies
                    .entry(std::mem::take(&mut proxy.name))
                    .or_insert(proxy);
            }
        }
    }

    fn groups(mut self) -> Vec<Group> {
        let mut groups = Vec::new();
        for (name, proxy) in &mut self.proxies {
            let Some(names) = proxy.all.take() else {
                continue;
            };
            groups.push(Group {
                name: name.clone(),
                kind: proxy.kind.clone(),
                now: proxy.now.take().unwrap_or_default(),
                pinned: proxy.fixed.as_ref().is_some_and(|value| !value.is_empty()),
                hidden: proxy.hidden,
                icon: proxy.icon.take().filter(|value| !value.is_empty()),
                // Only missing/empty means inherit. Keep malformed sources
                // invalid so a test cannot silently contact the default host.
                test_url: match proxy.test_url.take() {
                    Value::Null => None,
                    Value::String(s) if s.is_empty() => None,
                    Value::String(s) if s.len() <= 4096 => Some(s),
                    _ => Some(String::new()),
                },
                selectable: proxy.fixed.is_some()
                    || is_selector(&proxy.kind)
                    || matches!(
                        proxy.kind.to_ascii_lowercase().as_str(),
                        "urltest" | "url-test"
                    ),
                nodes: names
                    .into_iter()
                    .map(|name| Node {
                        name,
                        ..Node::default()
                    })
                    .collect(),
            });
        }
        // The top-level object is unordered. GLOBAL's members carry profile
        // order. Keep unlisted groups deterministic.
        if let Some(global) = groups.iter().find(|g| g.name == "GLOBAL") {
            let order: BTreeMap<_, _> = global
                .nodes
                .iter()
                .enumerate()
                .map(|(i, node)| (node.name.clone(), i))
                .collect();
            groups.sort_by_key(|group| {
                (
                    group.name == "GLOBAL",
                    order.get(&group.name).copied().unwrap_or(usize::MAX),
                )
            });
        }
        // Generic history is not attributed to a URL. A shared member may
        // have just been measured in a completely different group.
        for node in groups.iter().flat_map(|group| &group.nodes) {
            if let Some(proxy) = self.proxies.get_mut(&node.name) {
                proxy.membership_count += 1;
            }
        }
        for node in groups.iter_mut().flat_map(|group| &mut group.nodes) {
            if let Some(proxy) = self.proxies.get(&node.name) {
                node.kind.clone_from(&proxy.kind);
                if proxy.membership_count > 1 {
                    continue;
                }
                node.delay = proxy
                    .history
                    .as_ref()
                    .and_then(|h| h.last())
                    .and_then(|sample| sample.delay)
                    .or(proxy.delay)
                    .filter(|&ms| ms != 0);
            }
        }
        groups
    }
}

#[derive(Deserialize)]
struct Tracker {
    id: String,
    metadata: Option<ConnectionMetadata>,
    upload: u64,
    download: u64,
    chains: Option<Vec<String>>,
    rule: Option<String>,
    #[serde(default, rename = "rulePayload")]
    rule_payload: Value,
    start: Option<String>,
}

// Skip unrelated metadata while decoding each row. Individual fields may be
// null or of an unexpected type on older cores.
#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct ConnectionMetadata {
    host: Value,
    sniff_host: Value,
    network: Value,
    #[serde(rename = "type")]
    kind: Value,
    #[serde(rename = "sourceIP")]
    source_ip: Value,
    source_port: Value,
    #[serde(rename = "destinationIP")]
    destination_ip: Value,
    destination_port: Value,
    remote_destination: Value,
    process: Value,
    process_path: Value,
}

fn connection_list<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Vec<Connection>, D::Error> {
    Ok(Option::<Vec<Connection>>::deserialize(de)?.unwrap_or_default())
}

fn connection_text(value: Value) -> String {
    match value {
        Value::String(s) if !s.trim().is_empty() => s,
        _ => String::new(),
    }
}

impl From<Tracker> for Connection {
    fn from(row: Tracker) -> Self {
        let m = row.metadata.unwrap_or_default();
        let destination_port = connection_port(&m.destination_port);
        let mut host = connection_text(m.host);
        let mut address = connection_text(m.destination_ip);
        let host_reported = !host.is_empty();
        let ip_reported = !address.is_empty();
        let sniff_host = connection_text(m.sniff_host);
        if address.is_empty() {
            address = connection_text(m.remote_destination);
        }
        if host.is_empty() {
            host.clone_from(&address);
        }
        let mut network = connection_text(m.network);
        network.make_ascii_lowercase();
        Self {
            id: row.id,
            network,
            kind: connection_text(m.kind),
            source: endpoint(
                &connection_text(m.source_ip),
                connection_port(&m.source_port),
            ),
            destination: endpoint(
                if address.is_empty() { &host } else { &address },
                destination_port,
            ),
            host,
            host_reported,
            sniff_host: (!sniff_host.is_empty()).then(|| sniff_host.into_boxed_str()),
            ip_reported,
            destination_port,
            process: connection_text(m.process),
            process_path: connection_text(m.process_path),
            rule: row.rule.unwrap_or_default(),
            rule_payload: connection_text(row.rule_payload),
            chains: row.chains.unwrap_or_default(),
            upload: row.upload,
            download: row.download,
            start: row.start.unwrap_or_default(),
        }
    }
}

fn connection_port(port: &Value) -> Option<u16> {
    port.as_u64()
        .and_then(|n| u16::try_from(n).ok())
        .or_else(|| port.as_str()?.parse::<u16>().ok())
}

fn endpoint(host: &str, port: Option<u16>) -> String {
    match port {
        Some(p) if host.contains(':') && !host.starts_with('[') => format!("[{host}]:{p}"),
        Some(p) if !host.is_empty() => format!("{host}:{p}"),
        _ => host.to_owned(),
    }
}

impl Connection {
    pub fn host_endpoint(&self) -> String {
        endpoint(&self.host, self.destination_port)
    }

    /// Mirror Metadata.RuleHost. The table's display fallback can be the
    /// dialer's remote endpoint, which must never seed a user rule.
    pub fn rule_domain(&self) -> Option<&str> {
        self.sniff_host
            .as_deref()
            .or_else(|| self.host_reported.then_some(self.host.as_str()))
            .filter(|host| host.parse::<std::net::IpAddr>().is_err())
    }

    pub fn destination_ip(&self) -> Option<std::net::IpAddr> {
        if !self.ip_reported {
            return None;
        }
        if self.destination_port.is_some() {
            Some(self.destination.parse::<std::net::SocketAddr>().ok()?.ip())
        } else {
            self.destination.parse().ok()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::forwarding::forwarded_ids;
    use super::*;
    use std::{
        io::{BufRead, BufReader, Write},
        net::TcpListener,
        thread,
    };

    fn managed_name() -> String {
        format!("jetclash-{}-0123456789abcdef", crate::rules::CATALOG[0].id)
    }

    fn table<T: DeserializeOwned>(data: &[u8], limit: u64) -> Result<T> {
        read_rule_table(ureq::Body::builder().data(data), limit)
    }

    #[test]
    fn large_table_keeps_display_rows_and_absolute_managed_positions() {
        let name = managed_name();
        let inline = format!(
            r#"{{"type":"Domain","proxy":"DIRECT","payload":"{}"}},"#,
            "x".repeat(512)
        );
        let n = MAX_RESPONSE as usize / inline.len() + 1;
        let input = format!(
            r#"{{"rules":[{}
            {{"type":"RuleSet","payload":"external","proxy":"DIRECT","disabled":true}},
            {{"type":"Domain","payload":"{name}","proxy":"DIRECT"}},
            {{"kind":"rUlEsEt","payload":"{name}","target":"A","disabled":false}},
            {{"type":"Match","proxy":"DIRECT"}}
        ]}}"#,
            inline.repeat(n)
        );
        assert!(input.len() > MAX_RESPONSE as usize);
        let rows = table::<RuleTable>(input.as_bytes(), MAX_RULES_RESPONSE).unwrap();
        assert_eq!(rows.len(), n + 4);
        assert_eq!(rows.get(n).unwrap().payload, "external");
        let managed = table::<ManagedRules>(input.as_bytes(), MAX_RULES_RESPONSE)
            .unwrap()
            .0;
        assert_eq!(managed.len(), 1);
        assert_eq!(managed[0].0, n + 2);
        assert_eq!(managed[0].1.payload, name);
        assert_eq!(managed[0].1.target, "A");
    }

    #[test]
    fn managed_table_rejects_disabled_excess_and_incomplete_data_without_echoing_it() {
        let row = json!({"type":"RuleSet","payload":managed_name(),"proxy":"private-target"});
        let input = json!({"rules":[row]}).to_string();
        assert!(table::<ManagedRules>(input.as_bytes(), MAX_RULES_RESPONSE).is_ok());
        assert!(table::<ManagedRules>(input.as_bytes(), 12).is_err());
        let excess = vec![row.clone(); crate::rules::CATALOG.len() + 1];
        let mut wrapped = row.clone();
        wrapped["extra"] = json!({"disabled":true});
        let mut disabled = row;
        disabled["disabled"] = json!(true);
        for invalid in [
            json!({"rules":[disabled]}).to_string(),
            json!({"rules":[wrapped]}).to_string(),
            json!({"rules":excess}).to_string(),
            format!("{input} private-target"),
            input[..input.len() - 1].to_owned(),
        ] {
            let err = table::<ManagedRules>(invalid.as_bytes(), MAX_RULES_RESPONSE)
                .err()
                .unwrap();
            assert!(!format!("{err:#}").contains("private-target"));
        }
    }

    #[test]
    fn managed_provider_requires_an_explicit_rule_count() {
        let name = managed_name();
        let counts = |info: Value| {
            serde_json::from_value::<Providers>(
                json!({"providers":{(name.clone()):info,"external":{}}}),
            )
            .unwrap()
            .rule_counts()
        };
        assert_eq!(
            counts(json!({"ruleCount":0})).unwrap(),
            BTreeMap::from([(name.clone(), 0)])
        );
        for missing in [json!({}), json!({"ruleCount":null,"count":7})] {
            assert!(!format!("{:#}", counts(missing).unwrap_err()).contains(&name));
        }
    }

    #[cfg(any(target_os = "macos", windows))]
    #[test]
    fn inline_outbounds_require_unique_instance_ids_even_when_names_match() -> Result<()> {
        let id = uuid::Uuid::new_v4();
        let next = uuid::Uuid::new_v4();
        let node = json!({"type":"Direct","name":"Node","id":id});
        let read = |proxies: Value| -> Result<InlineProviders> {
            serde_json::from_value::<Providers<Object<InlineNode>>>(json!({"providers":{
                "Group":{"vehicleType":"Compatible","proxies":[{"name":"Group","type":"Selector","all":["Node"]}]},
                "Source":{"vehicleType":"Inline","proxies":proxies}
            }}))?.inline()
        };
        let loaded = read(json!([node,{"type":"Direct","name":"Node","id":next}]))?;
        assert_eq!(loaded.names.len(), 1);
        assert_eq!(loaded.names["Source"], ["Node", "Node"]);
        assert_eq!(loaded.ids, std::collections::HashSet::from([id, next]));
        for bad in [
            json!([]),
            json!([node, node]),
            json!([{"name":"Node","type":"Direct"}]),
            json!([{"name":"Node","type":"Direct","id":uuid::Uuid::nil()}]),
            json!([{"name":"Node","type":"Selector","all":[],"id":id}]),
            json!([{"name":"","type":"Direct","id":id}]),
            json!([["Node", "Direct", id, null]]),
        ] {
            assert!(read(bad).is_err());
        }
        Ok(())
    }

    #[test]
    fn memory_accepts_snapshot_and_skips_mihomo_stream_placeholder() {
        assert_eq!(
            memory_sample(br#"{"inuse":480,"oslimit":0}"#.as_slice()).unwrap(),
            480
        );
        let stream = b"{\"inuse\":0}\n{\"inuse\":1024}\n{\"inuse\":1200}\n";
        assert_eq!(memory_sample(stream.as_slice()).unwrap(), 1024);
        assert_eq!(memory_sample(br#"{"inUse":0}"#.as_slice()).unwrap(), 0);
        let bad = br#"{"inuse":"private-url"}"#;
        assert!(
            !format!("{:#}", memory_sample(bad.as_slice()).unwrap_err()).contains("private-url")
        );
    }

    #[test]
    fn groups_follow_profile_order_and_core_pinning_support() {
        let snapshot: Proxies = serde_json::from_value(json!({"proxies":{
            "GLOBAL":{"type":"Selector","all":["DIRECT","Zulu","Alpha"]},
            "Alpha":{"type":"Fallback","all":["DIRECT"]},
            "Zulu":{"type":"Fallback","fixed":"","all":["DIRECT"]}
        }}))
        .unwrap();
        let groups = snapshot.groups();
        let order: Vec<_> = groups
            .iter()
            .map(|g| (g.name.as_str(), g.selectable))
            .collect();
        assert_eq!(order, [("Zulu", true), ("Alpha", false), ("GLOBAL", true)]);
    }

    #[test]
    fn worker_client_has_no_proxy_or_redirects() {
        fn worker<T: Send + Sync + Clone>() {}
        worker::<Controller>();
        let client = Controller::new(0, "test");
        assert!(client.agent.config().proxy().is_none());
        assert_eq!(client.agent.config().max_redirects(), 0);
        assert!(client.authorization.unwrap().is_sensitive());
    }

    #[test]
    fn invalid_ids_cannot_be_normalized_to_close_all() {
        for id in ["", ".", ".."] {
            assert!(segment(id).is_err());
        }
        assert_eq!(segment("a/b ?#%主").unwrap(), "a%2Fb%20%3F%23%25%E4%B8%BB");
        let id = "e0cb5413-0762-4283-aa51-cc309fdbff83";
        assert_eq!(segment(id).unwrap(), id);
    }

    #[test]
    fn forwarding_cleanup_requires_the_complete_private_inbound_identity() -> Result<()> {
        let id = "e0cb5413-0762-4283-aa51-cc309fdbff83";
        let expected = BTreeMap::from([("jetclash-forward-fixture".to_owned(), 31234)]);
        let valid = json!({"id":id,"metadata":{
            "type":"Vless", "inboundName":"jetclash-forward-fixture",
            "inboundPort":"31234", "inboundIP":"127.0.0.1"
        }});
        let mut rows = vec![valid.clone()];
        for (key, value) in [
            ("inboundPort", json!(31235)),
            ("inboundName", json!("jetclash-forward-other")),
            ("inboundIP", json!("192.0.2.1")),
            ("type", json!("HTTP")),
        ] {
            let mut row = valid.clone();
            row["metadata"][key] = value;
            rows.push(row);
        }
        let mut invalid = valid;
        invalid["id"] = "..".into();
        rows.push(invalid);
        let bytes = serde_json::to_vec(&json!({"connections": rows}))?;
        assert_eq!(forwarded_ids(bytes.as_slice(), &expected)?, [id]);
        assert!(forwarded_ids(bytes.as_slice(), &BTreeMap::new())?.is_empty());
        Ok(())
    }

    #[test]
    fn forwarding_cleanup_distinguishes_an_empty_table_from_an_incomplete_one() -> Result<()> {
        let expected = BTreeMap::from([("jetclash-forward-fixture".to_owned(), 31234)]);
        for empty in [r#"{"connections":null}"#, r#"{"connections":[]}"#] {
            assert!(forwarded_ids(empty.as_bytes(), &expected)?.is_empty());
        }
        for bad in [
            "{}",
            r#"{"connections":[],"connections":null}"#,
            r#"{"connections":[{"id":"sensitive-host"}]"#,
            r#"{"connections":[],"private":"sensitive-host"} trailing"#,
        ] {
            let error = forwarded_ids(bad.as_bytes(), &expected).unwrap_err();
            assert!(!format!("{error:#}").contains("sensitive-host"));
        }
        Ok(())
    }

    #[test]
    fn forwarding_cleanup_verifies_a_successful_delete_removed_the_right_tracker() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let client = Controller::new(listener.local_addr()?.port(), "test");
        let expected = BTreeMap::from([("jetclash-forward-fixture".to_owned(), 31234)]);
        let id = "653f75f6-f610-4bf8-b302-124f8f2670e3";
        let table = json!({"connections":[{"id":id,"metadata":{
            "type":"Vless", "inboundName":"jetclash-forward-fixture",
            "inboundPort":31234, "inboundIP":"127.0.0.1"
        }}]})
        .to_string();
        let server = thread::spawn(move || -> Result<()> {
            for path in [
                "GET /connections".to_string(),
                format!("DELETE /connections/{id}"),
                "GET /connections".to_string(),
            ] {
                let (mut stream, _) = listener.accept()?;
                stream.set_read_timeout(Some(Duration::from_secs(2)))?;
                let mut lines = BufReader::new(&stream).lines();
                assert_eq!(lines.next().unwrap()?, format!("{path} HTTP/1.1"));
                for line in lines {
                    if line?.is_empty() {
                        break;
                    }
                }
                let (status, data) = if path.starts_with("GET") {
                    ("200 OK", table.as_str())
                } else {
                    ("204 No Content", "")
                };
                write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{data}",
                    data.len()
                )?;
            }
            Ok(())
        });
        let error = client.close_forwarded(&expected).unwrap_err();
        server.join().unwrap()?;
        assert!(!format!("{error:#}").contains(id));
        Ok(())
    }

    #[test]
    fn automatic_delete_keeps_the_id_and_reports_controller_failure() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = Controller::new(listener.local_addr().unwrap().port(), "test");
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut input = BufReader::new(&stream).lines().map(Result::unwrap);
            assert_eq!(input.next().unwrap(), "DELETE /connections/a%2Fb HTTP/1.1");
            for line in input {
                if line.is_empty() {
                    break;
                }
            }
            write!(
                stream,
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
        });
        let timeout = Duration::from_secs(1);
        assert!(client.close_with_timeout(Some(".."), timeout).is_err());
        let error = client.close_with_timeout(Some("a/b"), timeout).unwrap_err();
        server.join().unwrap();
        assert!(error.to_string().contains("404"));
    }

    #[test]
    fn delay_encodes_one_query_value_and_rejects_redirects_without_echoing_data() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = Controller::new(addr.port(), "test-secret");
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut input = BufReader::new(&stream).lines().map(Result::unwrap);
            let line = input.next().unwrap();
            assert_eq!(
                line,
                "GET /proxies/A%2FB/delay?url=http%3A%2F%2F127.0.0.1%2F%3Fa%3D1%26b%3D2&timeout=5000 HTTP/1.1"
            );
            assert!(
                input
                    .take_while(|line| !line.is_empty())
                    .any(|line| line.eq_ignore_ascii_case("Authorization: Bearer test-secret"))
            );
            write!(stream, "HTTP/1.1 302 Found\r\nLocation: http://{addr}/test-secret\r\nContent-Length: 11\r\nConnection: close\r\n\r\ntest-secret").unwrap();
        });
        let err = client
            .delay("A/B", "http://127.0.0.1/?a=1&b=2")
            .unwrap_err();
        server.join().unwrap();
        assert_eq!(format!("{err:#}"), "Controller returned HTTP 302");
    }

    #[test]
    fn shared_members_do_not_inherit_generic_history() {
        let snapshot: Proxies = serde_json::from_value(json!({"proxies": {
            "A": {"all":["shared"], "testUrl":"https://a.test/"},
            "B": {"all":["shared"], "test-url":"https://b.test/"},
            "C": {"all":["shared"], "test_url":false},
            "D": {"all":["shared"], "testUrl":""},
            "shared": {"type":"Socks5", "history":[{"delay":12}], "delay":18}
        }}))
        .unwrap();
        let groups = snapshot.groups();
        assert_eq!(groups[0].test_url.as_deref(), Some("https://a.test/"));
        assert_eq!(groups[1].test_url.as_deref(), Some("https://b.test/"));
        let state = crate::data::State::default();
        assert!(crate::data::validate_test_url(groups[2].latency_url(&state)).is_err());
        assert_eq!(groups[3].latency_url(&state), state.preferences.test_url);
        assert!(groups.iter().all(|g| g.nodes[0].delay.is_none()));
    }

    #[test]
    fn provider_members_keep_group_order_and_latest_measurement() {
        let mut snapshot: Proxies = serde_json::from_value(json!({"proxies": {
            "Auto": {"type":"URLTest","all":["remote","DIRECT","gone"],"now":"remote"},
            "DIRECT": {"type":"Direct","history":[{"delay":42},{"delay":0}]},
            "Pool": {"type":"LoadBalance","all":["Auto"]}
        }}))
        .unwrap();
        assert!(snapshot.missing_members());
        snapshot.add_members(serde_json::from_value(json!({"providers":{
            "file": {"proxies":[{"name":"remote","type":"Socks5","history":[{"delay":41},{"delay":12}]}]}
        }})).unwrap());
        let groups = snapshot.groups();
        assert!(groups[0].selectable);
        assert!(!groups[1].selectable);
        assert_eq!(groups[1].nodes[0].kind, "URLTest");
        let nodes = &groups[0].nodes;
        assert_eq!(nodes[0].kind, "Socks5");
        assert_eq!(nodes[0].delay, Some(12));
        assert_eq!(nodes[1].delay, None);
        assert_eq!(nodes[2].name, "gone");
    }

    #[test]
    fn connection_metadata_separates_process_and_path_and_resolves_remote() {
        let row = |metadata| {
            serde_json::from_value::<Connection>(json!({
                "id":"one", "upload":0, "download":0, "metadata":metadata,
                "rule":"DomainSuffix", "rulePayload":"example.invalid"
            }))
            .unwrap()
        };
        let c = row(json!({
            "host":"example.invalid", "destinationIP":"192.0.2.1", "remoteDestination":"192.0.2.2",
            "destinationPort":"443", "type":"Mixed", "network":"TCP",
            "process":"demo", "processPath":"/synthetic/demo"
        }));
        assert_eq!(c.host_endpoint(), "example.invalid:443");
        assert_eq!(c.rule_domain(), Some("example.invalid"));
        assert_eq!(c.destination_ip(), Some("192.0.2.1".parse().unwrap()));
        assert_eq!(c.destination, "192.0.2.1:443");
        assert_eq!(c.kind, "Mixed");
        assert_eq!(c.network, "tcp");
        assert_eq!(c.rule_payload, "example.invalid");
        assert_eq!(c.process, "demo");
        assert_eq!(c.process_path, "/synthetic/demo");
        assert!(!format!("{c:?}").contains("demo"));
        let c = row(json!({
            "host":"", "destinationIP":null, "remoteDestination":"2001:db8::1",
            "destinationPort":80, "process":" ", "processPath":"/synthetic/only"
        }));
        assert_eq!(c.host_endpoint(), "[2001:db8::1]:80");
        assert!(c.rule_domain().is_none() && c.destination_ip().is_none());
        assert_eq!(c.destination, c.host_endpoint());
        assert!(c.process.is_empty());
        assert_eq!(c.process_path, "/synthetic/only");
        let c = row(json!({"host":"original.test", "sniffHost":"served.test",
            "destinationIP":"2001:db8::1", "destinationPort":443}));
        assert_eq!(c.rule_domain(), Some("served.test"));
        assert_eq!(c.destination_ip(), Some("2001:db8::1".parse().unwrap()));
        let c = row(json!({"remoteDestination":"unrelated.test"}));
        assert!(c.rule_domain().is_none() && c.destination_ip().is_none());
        let c = row(json!({"destinationPort":65536,"process":false,"processPath":null}));
        assert!(c.process.is_empty() && c.process_path.is_empty());
        assert_eq!(c.destination_port, None);
        assert!(c.host_endpoint().is_empty());
    }

    #[test]
    fn connection_snapshot_handles_string_ports_ipv6_and_unresolved_hosts() {
        let snapshot: Connections = serde_json::from_value(json!({
            "uploadTotal": 100, "downloadTotal": 200, "memory": 4096,
            "connections": [{"id":"one","upload":22,"download":34,"metadata":{
                "network":"Tcp","sourceIP":"::1","sourcePort":"1234",
                "destinationIP":"","destinationPort":443,"host":"example.invalid",
                "process":"browser"
            }}]
        }))
        .unwrap();
        let item = &snapshot.items[0];
        assert_eq!(item.source, "[::1]:1234");
        assert_eq!(item.destination, "example.invalid:443");
        assert_eq!(item.process, "browser");
        assert_eq!((snapshot.upload, item.upload), (100, 22));
        assert_eq!(snapshot.memory, Some(4096));
        let empty: Connections = serde_json::from_value(json!({
            "uploadTotal":0,"downloadTotal":0,"connections":null
        }))
        .unwrap();
        assert!(empty.items.is_empty());
    }

    #[test]
    fn healthcheck_proxy_provider_encodes_path_and_query_and_handles_204_and_errors() -> Result<()>
    {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let client = Controller::new(listener.local_addr()?.port(), "test-secret");
        for bad in ["", ".", ".."] {
            assert!(
                client.healthcheck_proxy_provider(bad).is_err(),
                "name: {bad}"
            );
        }
        assert!(
            client
                .healthcheck_proxy_provider_with_options("sub", Some("ftp://bad.invalid"), None)
                .is_err()
        );
        for bad_timeout in [0, 32768] {
            assert!(
                client
                    .healthcheck_proxy_provider_with_options("sub", None, Some(bad_timeout))
                    .is_err(),
                "timeout: {bad_timeout}"
            );
        }

        let cases = [
            (
                "GET /providers/proxies/A%2FB%20%E4%B8%BB/healthcheck HTTP/1.1",
                "204 No Content",
                "",
            ),
            (
                "GET /providers/proxies/A%2FB/healthcheck?url=http%3A%2F%2F127.0.0.1%2F%3Fa%3D1%26b%3D2&timeout=3000 HTTP/1.1",
                "200 OK",
                "",
            ),
            (
                "GET /providers/proxies/missing/healthcheck HTTP/1.1",
                "404 Not Found",
                "secret-body",
            ),
            (
                "GET /providers/proxies/broken/healthcheck HTTP/1.1",
                "500 Internal Server Error",
                "secret-body",
            ),
        ];
        let server = thread::spawn(move || -> Result<()> {
            for (expected_line, status, body) in cases {
                let (mut stream, _) = listener.accept()?;
                stream.set_read_timeout(Some(Duration::from_secs(2)))?;
                let mut input = BufReader::new(&stream).lines();
                assert_eq!(input.next().unwrap()?, expected_line);
                let mut has_auth = false;
                for line in input {
                    let line = line?;
                    if line.is_empty() {
                        break;
                    }
                    if line.eq_ignore_ascii_case("Authorization: Bearer test-secret") {
                        has_auth = true;
                    }
                }
                assert!(has_auth);
                write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )?;
            }
            Ok(())
        });

        client.healthcheck_proxy_provider("A/B 主")?;
        client.healthcheck_proxy_provider_with_options(
            "A/B",
            Some("http://127.0.0.1/?a=1&b=2"),
            Some(3000),
        )?;
        for (name, expected_code) in [("missing", "404"), ("broken", "500")] {
            let err = client.healthcheck_proxy_provider(name).unwrap_err();
            let text = format!("{err:#}");
            assert!(text.contains(expected_code), "{name}: {text}");
            assert!(!text.contains("secret-body"), "{name}: {text}");
        }
        server.join().unwrap()?;
        Ok(())
    }
}
