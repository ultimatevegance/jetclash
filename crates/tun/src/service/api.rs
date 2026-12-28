//! Only the service can connect to the real controller. Use a private socket
//! in a mode-0700 directory or a LocalSystem-only named pipe. Explicitly
//! construct every HTTP request; never forward caller headers or raw bytes.
use super::platform;
use anyhow::{Context, Result, ensure};
use jetclash_tun::hosted::{
    Policy,
    wire::{self, Call, Channel, Reply},
};
use percent_encoding::percent_decode_str;
use serde_json::{Value, json};
use std::{
    fmt,
    io::{BufRead, BufReader, Read, Write},
    path::PathBuf,
    time::Duration,
};
use ureq::{
    Agent, Body, Error,
    http::{Request, Response, header},
    unversioned::{
        resolver::DefaultResolver,
        transport::{Buffers, ConnectionDetails, Connector, LazyBuffers, NextTimeout, Transport},
    },
};

const IO: &str = "Private controller unavailable";
const REFUSED: &str = "Request refused";
const READ: Duration = Duration::from_secs(2);
const CHANGE: Duration = Duration::from_secs(8);
const SHORT: Duration = Duration::from_millis(800);
const MAX_RULES: u64 = 512 << 20;
const MAX_REPLY: u64 = 16 << 20;

struct Private {
    endpoint: PathBuf,
    pid: u32,
}

struct Connection {
    pipe: Channel,
    buffers: LazyBuffers,
}

impl fmt::Debug for Private {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Private")
    }
}

impl fmt::Debug for Connection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Connection")
    }
}

fn budget(timeout: NextTimeout) -> Duration {
    timeout
        .not_zero()
        .map_or(READ, |t| *t)
        .max(Duration::from_millis(1))
}

impl Connector for Private {
    type Out = Connection;
    fn connect(
        &self,
        details: &ConnectionDetails,
        _: Option<()>,
    ) -> Result<Option<Connection>, Error> {
        let timeout = budget(details.timeout).min(READ);
        let socket = platform::controller(&self.endpoint, self.pid, timeout)?;
        Ok(Some(Connection {
            pipe: Channel::new(socket, timeout),
            buffers: LazyBuffers::new(32 << 10, 32 << 10),
        }))
    }
}

impl Transport for Connection {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.buffers
    }
    fn transmit_output(&mut self, count: usize, timeout: NextTimeout) -> Result<(), Error> {
        self.pipe.reset(budget(timeout.for_write()));
        self.pipe.write_all(&self.buffers.output()[..count])?;
        Ok(())
    }
    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, Error> {
        self.pipe.reset(budget(timeout.for_read()));
        let n = self.pipe.read(self.buffers.input_append_buf())?;
        self.buffers.input_appended(n);
        Ok(n != 0)
    }
    fn is_open(&mut self) -> bool {
        // No pooled stream can survive replacement of the child or controller.
        false
    }
}

fn unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"-._~".contains(&b)
}

fn encoded(input: &str) -> bool {
    let mut s = input.as_bytes();
    while let Some((&b, tail)) = s.split_first() {
        if unreserved(b) {
            s = tail;
        } else if b == b'%' && tail.len() >= 2 && tail[..2].iter().all(u8::is_ascii_hexdigit) {
            s = &tail[2..];
        } else {
            return false;
        }
    }
    true
}

fn segment(input: &str) -> bool {
    encoded(input)
        && percent_decode_str(input).decode_utf8().is_ok_and(|s| {
            !matches!(s.as_ref(), "" | "." | "..") && !s.chars().any(char::is_control)
        })
}

fn delay(query: &str) -> bool {
    let Some((url, ms)) = query
        .strip_prefix("url=")
        .and_then(|s| s.split_once("&timeout="))
    else {
        return false;
    };
    let url = url.replace('+', " ");
    let Ok(url) = percent_decode_str(&url).decode_utf8() else {
        return false;
    };
    (url.starts_with("https://") || url.starts_with("http://"))
        && !url.chars().any(char::is_control)
        && ms.parse::<i16>().is_ok_and(|v| v > 0)
        && !query.contains(['#', '\r', '\n', ' '])
        && query.matches('&').count() == 1
}

/// An exact allowlist, including query shape and mutation payloads. A config
/// reload never enters this path. In particular no arbitrary PATCH, upgrades,
/// restarts, debug routes, storage endpoints or local paths are accepted.
fn allowed(call: &Call) -> bool {
    if !(1..=65_000).contains(&call.timeout_ms) || call.path.len() > 32_768 {
        return false;
    }
    let method = call.method.as_str();
    let path = call.path.as_str();
    let one = |key: &str| {
        let arg = call.argument.as_ref()?.as_object()?;
        if arg.len() != 1 {
            return None;
        }
        arg.get(key)?.as_str()
    };
    if let ("PATCH", "/configs") = (method, path) {
        return matches!(one("mode"), Some("rule" | "global" | "direct"))
            || matches!(
                one("log-level"),
                Some("trace" | "debug" | "info" | "warning" | "error" | "silent")
            );
    }
    if let Some(id) = path.strip_prefix("/proxies/") {
        if method == "PUT" {
            return segment(id)
                && one("name").is_some_and(|name| !name.is_empty() && !name.contains('\0'));
        }
        if call.argument.is_some() {
            return false;
        }
        if let Some((name, query)) = id.split_once("/delay?") {
            return method == "GET" && segment(name) && delay(query);
        }
        return matches!(method, "GET" | "DELETE") && segment(id);
    }
    if call.argument.is_some() {
        return false;
    }
    if let Some(id) = path.strip_prefix("/providers/proxies/") {
        if method != "GET" {
            return false;
        }
        if let Some((name, query)) = id.split_once("/healthcheck?") {
            return segment(name) && delay(query);
        }
        return id.strip_suffix("/healthcheck").is_some_and(segment);
    }
    match method {
        "GET" => matches!(
            path,
            "/version"
                | "/configs"
                | "/connections"
                | "/memory"
                | "/proxies"
                | "/rules"
                | "/providers/rules"
                | "/providers/proxies"
        ),
        "POST" => path == "/cache/dns/flush",
        "DELETE" => {
            path == "/connections" || path.strip_prefix("/connections/").is_some_and(segment)
        }
        // A service proxy provider is always an inspected inline snapshot.
        // Updating an inline provider through Mihomo only changes its timestamp.
        "PUT" => path.strip_prefix("/providers/rules/").is_some_and(segment),
        _ => false,
    }
}

pub(super) struct Api(Agent);

impl Api {
    pub fn new(endpoint: PathBuf, pid: u32) -> Self {
        let config = Agent::config_builder()
            .max_redirects(0)
            .http_status_as_error(false)
            .proxy(None)
            .max_idle_connections(0)
            .timeout_global(Some(READ))
            .build();
        Self(Agent::with_parts(
            config,
            Private { endpoint, pid },
            DefaultResolver::default(),
        ))
    }

    fn send(
        &self,
        method: &str,
        path: &str,
        data: Option<&Value>,
        timeout: Duration,
    ) -> Result<Response<Body>> {
        // The numerical host prevents resolver I/O. The custom connector has
        // no TCP fallback, including when the internal socket disappears.
        let request = Request::builder()
            .method(method)
            .uri(format!("http://127.0.0.1{path}"))
            .header(header::ACCEPT, "application/json")
            .header(header::CONNECTION, "close")
            .header(header::CONTENT_TYPE, "application/json");
        let bytes = data
            .map(serde_json::to_vec)
            .transpose()?
            .unwrap_or_default();
        let request = request.body(bytes.as_slice()).ok().context(IO)?;
        let request = self
            .0
            .configure_request(request)
            .timeout_global(Some(timeout))
            .build();
        let response = self.0.run(request).ok().context(IO)?;
        ensure!(
            !response.status().is_redirection()
                && !response.headers().contains_key(header::CONTENT_RANGE)
                && (method != "GET" || !response.status().is_success() || response.status() == 200),
            IO
        );
        Ok(response)
    }

    pub(super) fn read(&self, path: &str, timeout: Duration) -> Result<Value> {
        let mut response = self.send("GET", path, None, timeout)?;
        ensure!(response.status() == 200, IO);
        let bytes = response
            .body_mut()
            .with_config()
            .limit(2 << 20)
            .read_to_vec()
            .ok()
            .context(IO)?;
        serde_json::from_slice(&bytes).ok().context(IO)
    }

    pub fn version(&self) -> bool {
        self.read("/version", SHORT)
            .is_ok_and(|v| v["version"] == "v1.19.35")
    }

    pub fn check(&self, policy: &Policy, enabled: bool) -> Result<()> {
        let status = self.read("/configs", READ)?;
        ensure!(policy.matches(&status, enabled), IO);
        Ok(())
    }

    pub fn abort_activation(&self) -> Result<()> {
        let body = json!({"tun":{"enable":false}});
        self.send("PATCH", "/configs", Some(&body), SHORT)?;
        Ok(())
    }

    pub fn toggle(&self, policy: &Policy, enabled: bool) -> Result<()> {
        let body = json!({"tun":{"enable":enabled}});
        let timeout = if enabled { CHANGE } else { READ };
        ensure!(
            self.send("PATCH", "/configs", Some(&body), timeout)?
                .status()
                == 204,
            IO
        );
        self.check(policy, enabled)
    }

    // In the pinned core a 400 is returned while decoding/parsing, before
    // ApplyConfig or any listener mutation. A timeout is ambiguous: a handler
    // can finish *after* its client disconnects. Never race it with a rollback.
    fn applied(response: Response<Body>) -> Result<bool> {
        match response.status().as_u16() {
            204 => Ok(true),
            400 => Ok(false),
            _ => anyhow::bail!(IO),
        }
    }

    pub fn reload(&self, document: Value) -> Result<bool> {
        let payload = serde_json::to_string(&document)?;
        let body = json!({"payload":payload});
        let res = self.send("PUT", "/configs", Some(&body), Duration::from_secs(55))?;
        Self::applied(res)
    }

    pub fn validate(call: &Call) -> Result<()> {
        ensure!(
            allowed(call) && serde_json::to_vec(call)?.len() <= wire::API_LIMIT,
            REFUSED
        );
        Ok(())
    }

    pub fn patch(&self, call: &Call) -> Result<bool> {
        ensure!(call.method == "PATCH", REFUSED);
        Self::validate(call)?;
        let budget = Duration::from_millis(call.timeout_ms.into()).min(CHANGE);
        Self::applied(self.send("PATCH", "/configs", call.argument.as_ref(), budget)?)
    }

    pub fn relay(&self, call: Call, ch: &mut Channel) -> Result<()> {
        // A PATCH must go through the session's pre/post network checks
        // before a successful HTTP status can be returned to the client.
        ensure!(call.method != "PATCH", REFUSED);
        Self::validate(&call)?;
        let timeout = Duration::from_millis(call.timeout_ms.into());
        ch.reset(timeout);
        let mut res = self.send(&call.method, &call.path, call.argument.as_ref(), timeout)?;
        ch.respond(Reply::Http(res.status().as_u16()))?;
        if !res.status().is_success() {
            // Upstream errors can quote a private path or subscription URL.
            wire::stream(&mut std::io::empty(), ch)?;
        } else if call.path == "/memory" {
            // A live stream begins with a synthetic zero. End the relay after
            // the first real sample even when the caller never closes it.
            let body = res.body_mut().with_config().limit(64 << 10).reader();
            let mut reader = BufReader::new(body);
            let mut samples = Vec::new();
            for _ in 0..2 {
                if reader.read_until(b'\n', &mut samples)? == 0 {
                    break;
                }
            }
            wire::stream(&mut samples.as_slice(), ch)?;
        } else {
            let limit = if call.path == "/rules" {
                MAX_RULES
            } else {
                MAX_REPLY
            };
            let mut reader = res.body_mut().with_config().limit(limit).reader();
            wire::stream(&mut reader, ch)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn call(method: &str, path: &str, argument: Option<Value>) -> Call {
        Call {
            method: method.into(),
            path: path.into(),
            argument,
            timeout_ms: 8000,
        }
    }
    #[test]
    fn only_narrow_controller_operations_are_available() {
        for (method, path) in [
            ("GET", "/configs"),
            ("GET", "/rules"),
            ("GET", "/providers/rules"),
            ("PUT", "/providers/rules/sample"),
            ("POST", "/cache/dns/flush"),
            ("GET", "/proxies/%E8%8A%82%E7%82%B9%20A"),
            ("DELETE", "/connections/abc-123"),
            (
                "GET",
                "/proxies/test/delay?url=https%3A%2F%2Fexample.invalid%2F&timeout=5000",
            ),
            ("GET", "/providers/proxies/sample/healthcheck"),
            (
                "GET",
                "/providers/proxies/%E8%8A%82%E7%82%B9%20A/healthcheck",
            ),
            (
                "GET",
                "/providers/proxies/sample/healthcheck?url=https%3A%2F%2Fexample.invalid%2F&timeout=5000",
            ),
        ] {
            assert!(allowed(&call(method, path, None)));
            assert!(!allowed(&call(method, path, Some(json!({"path":"test"})))));
        }
        for (method, path) in [
            ("GET", "/debug/pprof"),
            ("POST", "/upgrade"),
            ("POST", "/restart"),
            ("PUT", "/configs"),
            ("POST", "/upgrade/geo"),
            ("GET", "//example.invalid/"),
            ("PUT", "/proxies/"),
            ("GET", "/proxies/.."),
            ("GET", "/proxies/%2e."),
            ("GET", "/proxies/..%0d%0a"),
            ("GET", "/proxies/test?url=x"),
            ("GET", "/proxies/a/../../configs"),
            (
                "GET",
                "/proxies/test/delay?url=file%3A%2F%2Fexample&timeout=1000",
            ),
            ("DELETE", "/connections/"),
            ("GET", "/connections?interval=1"),
            ("PUT", "/providers/rules/../x"),
            ("PUT", "/providers/proxies/sample"),
            ("GET", "/providers/proxies/sample"),
            ("PUT", "/providers/proxies/sample/healthcheck"),
            ("POST", "/providers/proxies/sample/healthcheck"),
            ("DELETE", "/providers/proxies/sample/healthcheck"),
            ("GET", "/providers/proxies//healthcheck"),
            ("GET", "/providers/proxies/../healthcheck"),
            ("GET", "/providers/proxies/%2e./healthcheck"),
            ("GET", "/providers/proxies/..%0d%0a/healthcheck"),
            ("GET", "/providers/proxies/a/b/healthcheck"),
            ("GET", "/providers/proxies/sample/healthcheck/"),
            ("GET", "/providers/proxies/sample/healthcheck?"),
            ("GET", "/providers/proxies/sample/healthcheck?url=x"),
            (
                "GET",
                "/providers/proxies/sample/healthcheck?url=file%3A%2F%2Fexample&timeout=1000",
            ),
            (
                "GET",
                "/providers/proxies/sample/healthcheck?url=https%3A%2F%2Fexample.invalid%2F&timeout=0",
            ),
            (
                "GET",
                "/providers/proxies/sample/healthcheck?url=https%3A%2F%2Fexample.invalid%2F&timeout=5000&extra=1",
            ),
            ("GET", "/providers/proxies/sample/healthcheck/extra"),
        ] {
            assert!(!allowed(&call(method, path, None)));
        }
        assert!(allowed(&call(
            "PUT",
            "/proxies/a",
            Some(json!({"name":"test"}))
        )));
        for arg in [json!({"mode":"global"}), json!({"log-level":"warning"})] {
            assert!(allowed(&call("PATCH", "/configs", Some(arg))));
        }
        for arg in [
            json!({"tun":{"enable":true}}),
            json!({"mode":"global","mixed-port":80}),
            json!({"log-level":"trace","path":"x"}),
            json!({"mode":"typo"}),
            json!({"payload":"test"}),
        ] {
            for method in ["PATCH", "PUT"] {
                assert!(!allowed(&call(method, "/configs", Some(arg.clone()))));
            }
        }
    }
}
