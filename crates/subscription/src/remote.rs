use super::{
    MAX_BYTES, MAX_LINK, normalize,
    uri::{base64_text, decode},
};
use anyhow::{Result, anyhow, bail, ensure};
use reqwest::{blocking::Client, header::HeaderMap};
use serde::{Deserialize, Serialize};
use std::{
    io::Read,
    time::{Duration, Instant},
};
use url::Url;

/// Only transfer failures are eligible for an explicit retry using a different
/// route. URL validation, redirect policy and parsing errors are final.
#[derive(Debug)]
pub enum TransferError {
    Timeout,
    Request,
    Body,
    Status(u16),
}

impl std::fmt::Display for TransferError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Timeout => f.write_str("subscription timeout"),
            Self::Request => f.write_str("subscription request failed"),
            Self::Body => f.write_str("cannot read subscription body"),
            Self::Status(status) => write!(f, "subscription HTTP status {status}"),
        }
    }
}
impl std::error::Error for TransferError {}

const MAX_REDIRECTS: usize = 10;
/// Default subscription client header accepted by Clash / Mihomo endpoints,
/// including panels that enforce a modern semver major version without
/// pinning a specific Mihomo release tag.
pub const DEFAULT_USER_AGENT: &str = "clash.meta/2.0";
const FALLBACK_USER_AGENTS: &[&str] = &["mihomo/2.0", "Clash/2.0"];
const REDIRECT_USER_AGENT: &str = "clash.meta/2.0";

#[derive(Clone)]
pub enum Proxy {
    Direct,
    Mihomo(u16),
    /// Manual OS endpoints, in host:port form, per destination scheme.
    System {
        http: Option<String>,
        https: Option<String>,
    },
}

#[derive(Clone)]
pub struct Options {
    pub user_agent: String,
    pub timeout_secs: u64,
    pub proxy: Proxy,
    /// Exact DNS names allowed as additional HTTPS redirect destinations on port 443.
    pub trusted_redirect_hosts: Vec<String>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            user_agent: DEFAULT_USER_AGENT.into(),
            timeout_secs: 20,
            proxy: Proxy::Direct,
            trusted_redirect_hosts: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    pub upload: u64,
    pub download: u64,
    pub total: u64,
    pub expire: Option<u64>,
}

#[derive(Clone)]
pub struct Downloaded {
    pub yaml: String,
    pub name: Option<String>,
    pub web_page: Option<String>,
    pub usage: Option<Usage>,
    pub interval_minutes: Option<u64>,
}

/// Untrusted provider metadata. Reject ambiguous browser URL spellings, including
/// empty userinfo and missing authorities that the URL parser would repair.
pub fn valid_web_page(s: &str) -> bool {
    s.len() <= 8192
        && !s.contains(|c: char| c.is_control() || c.is_whitespace() || c == '\\')
        && s.split_once("://").is_some_and(|(scheme, rest)| {
            let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
            (scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("http"))
                && !authority.is_empty()
                && !authority.contains('@')
        })
        && parse_http(s).is_ok()
}

fn valid_url(url: &Url) -> bool {
    matches!(url.scheme(), "https" | "http")
        && url.has_host()
        && url.username().is_empty()
        && url.password().is_none()
        && url.as_str().len() <= MAX_LINK
}

fn parse_http(s: &str) -> Result<Url> {
    ensure!(
        !s.contains(['\r', '\n', '\t', '\\']) && s.contains("://"),
        "invalid subscription URL"
    );
    let url = Url::parse(s).map_err(|_| anyhow!("invalid subscription URL"))?;
    ensure!(
        valid_url(&url),
        "expected HTTP(S) subscription without userinfo"
    );
    Ok(url)
}

/// Parse one subscription, preserving query tokens (including literal `+`).
pub fn parse_link(input: &str) -> Result<(String, Option<String>)> {
    ensure!(input.len() <= MAX_LINK, "subscription URL too long");
    let s = input.trim();
    let link = Url::parse(s).map_err(|_| anyhow!("invalid link"))?;
    let scheme = link.scheme();
    if scheme.eq_ignore_ascii_case("sub") {
        let rest = s.split_once("://").map(|(_, r)| r).unwrap_or_default();
        let (encoded, fragment) = rest.split_once('#').unwrap_or((rest, ""));
        let encoded = encoded.split_once('?').map_or(encoded, |(p, _)| p);
        let decoded = base64_text(encoded).ok_or_else(|| anyhow!("invalid subscription URL"))?;
        let target = decoded.trim().to_owned();
        parse_http(&target)?;
        let name = display_name(&decode(fragment));
        return Ok((target, name));
    }
    if !matches!(
        scheme,
        "jetclash" | "clash" | "clash-verge" | "clashmeta" | "mihomo" | "flclash"
    ) {
        parse_http(s)?;
        return Ok((s.into(), None));
    }
    ensure!(
        scheme != "clash" || link.host_str() == Some("install-config"),
        "unsupported deep link"
    );
    let name = link
        .query_pairs()
        .find(|(k, _)| k == "name")
        .and_then(|(_, v)| display_name(&v));
    let mut parts = link.query().unwrap_or_default().split('&');
    let mut target = parts
        .find_map(|p| p.strip_prefix("url="))
        .ok_or_else(|| anyhow!("missing subscription URL"))?
        .trim()
        .to_string();
    if parse_http(&target).is_ok() {
        for part in parts.filter(|p| !p.starts_with("name=")) {
            target.push('&');
            target.push_str(part);
        }
    } else {
        for _ in 0..2 {
            target = decode(&target);
            if parse_http(&target).is_ok() {
                break;
            }
        }
    }
    parse_http(&target)?;
    Ok((target, name))
}

fn display_name(s: &str) -> Option<String> {
    let s = s.trim();
    (!s.is_empty() && s.len() <= 512 && !s.chars().any(char::is_control)).then(|| s.to_owned())
}

fn field<'a>(s: &'a str, key: &str) -> Option<&'a str> {
    s.split(';')
        .filter_map(|f| f.split_once('='))
        .find(|(k, _)| k.trim().eq_ignore_ascii_case(key))
        .map(|(_, v)| v.trim().trim_matches('"'))
}

fn parse_nonneg_u64(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if let Ok(n) = s.parse::<u64>() {
        return Some(n);
    }
    let f = s.parse::<f64>().ok()?;
    (f.is_finite() && f >= 0.0 && f <= u64::MAX as f64).then_some(f as u64)
}

fn usage(headers: &HeaderMap) -> Option<Usage> {
    let (_, v) = headers.iter().find(|(k, _)| {
        k.as_str()
            .strip_suffix("subscription-userinfo")
            .is_some_and(|p| p.is_empty() || p.ends_with('-'))
    })?;
    let s = v.to_str().ok()?;
    let number = |key| field(s, key).and_then(parse_nonneg_u64);
    Some(Usage {
        upload: number("upload").unwrap_or_default(),
        download: number("download").unwrap_or_default(),
        total: number("total").unwrap_or_default(),
        expire: number("expire"),
    })
}

fn profile_name(headers: &HeaderMap, url: &Url) -> Option<String> {
    if let Some(v) = headers
        .get("content-disposition")
        .and_then(|h| std::str::from_utf8(h.as_bytes()).ok())
        && let Some(name) = field(v, "filename*")
            .and_then(|s| display_name(&decode(s.splitn(3, '\'').last()?)))
            .or_else(|| field(v, "filename").and_then(|s| display_name(&decode(s))))
    {
        return Some(name);
    }
    if let Some(v) = headers
        .get("profile-title")
        .and_then(|h| std::str::from_utf8(h.as_bytes()).ok())
    {
        return match v.strip_prefix("base64:") {
            Some(s) => base64_text(s).as_deref().and_then(display_name),
            None => display_name(v),
        };
    }
    if let Some(fragment) = url.fragment()
        && let Some(name) = display_name(&decode(fragment))
    {
        return Some(name);
    }
    // Avoid using opaque path tokens as display names.
    let last = decode(url.path_segments()?.next_back()?);
    display_name(&last).filter(|s| s.ends_with(".yaml") || s.ends_with(".yml"))
}

fn bounded(reader: impl Read, limit: usize, cancelled: &dyn Fn() -> bool) -> Result<Vec<u8>> {
    let mut reader = reader.take(limit as u64 + 1);
    let mut chunk = [0u8; 16 << 10];
    let mut bytes = Vec::new();
    loop {
        // Stop consuming both the network body and decompressed output when
        // the job is cancelled or its specific service session ends.
        ensure!(!cancelled(), "subscription cancelled");
        let n = match reader.read(&mut chunk) {
            Ok(0) => return Ok(bytes),
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(TransferError::Body.into()),
        };
        ensure!(n <= limit - bytes.len(), "subscription too large");
        bytes.extend_from_slice(&chunk[..n]);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Encoding {
    Identity,
    Gzip,
    Deflate,
}

fn content_encoding(headers: &HeaderMap) -> Result<Encoding> {
    let mut values = headers.get_all("content-encoding").iter();
    let Some(raw) = values.next() else {
        return Ok(Encoding::Identity);
    };
    ensure!(values.next().is_none(), "unsupported subscription encoding");
    let trimmed = raw.as_bytes().trim_ascii();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case(b"identity") {
        Ok(Encoding::Identity)
    } else if trimmed.eq_ignore_ascii_case(b"gzip") || trimmed.eq_ignore_ascii_case(b"x-gzip") {
        Ok(Encoding::Gzip)
    } else if trimmed.eq_ignore_ascii_case(b"deflate") {
        Ok(Encoding::Deflate)
    } else {
        bail!("unsupported subscription encoding")
    }
}

fn decode_body(
    encoding: Encoding,
    bytes: Vec<u8>,
    limit: usize,
    deadline: Instant,
    cancelled: &dyn Fn() -> bool,
) -> Result<Vec<u8>> {
    if encoding == Encoding::Identity {
        return Ok(bytes);
    }
    let timed_out = std::cell::Cell::new(false);
    let stop = || {
        if cancelled() {
            return true;
        }
        if Instant::now() >= deadline {
            timed_out.set(true);
            return true;
        }
        false
    };
    let finish = |res: Result<Vec<u8>>| {
        if timed_out.get() {
            Err(TransferError::Timeout.into())
        } else {
            res
        }
    };
    match encoding {
        Encoding::Identity => Ok(bytes),
        Encoding::Gzip => finish(bounded(
            flate2::read::MultiGzDecoder::new(&bytes[..]),
            limit,
            &stop,
        )),
        Encoding::Deflate => {
            let mut zlib = flate2::read::ZlibDecoder::new(&bytes[..]);
            match bounded(&mut zlib, limit, &stop) {
                Ok(decoded) => {
                    ensure!(zlib.total_in() == bytes.len() as u64, TransferError::Body);
                    Ok(decoded)
                }
                Err(err) => {
                    if timed_out.get() {
                        return Err(TransferError::Timeout.into());
                    }
                    let retry_raw = zlib.total_out() == 0
                        && matches!(
                            err.downcast_ref::<TransferError>(),
                            Some(TransferError::Body)
                        );
                    if !retry_raw {
                        return Err(err);
                    }
                    ensure!(!cancelled(), "subscription cancelled");
                    ensure!(Instant::now() < deadline, TransferError::Timeout);
                    let mut raw = flate2::read::DeflateDecoder::new(&bytes[..]);
                    let decoded = finish(bounded(&mut raw, limit, &stop))?;
                    ensure!(raw.total_in() == bytes.len() as u64, TransferError::Body);
                    Ok(decoded)
                }
            }
        }
    }
}

/// Validate an ASCII DNS name for the redirect list. This checks the spelling
/// only; DNS resolution may take place on the configured proxy.
pub fn valid_redirect_host(s: &str) -> bool {
    let Some((_, suffix)) = s.rsplit_once('.') else {
        return false;
    };
    s.len() <= 253
        && suffix.len() >= 2
        && (suffix.bytes().all(|b| b.is_ascii_alphabetic())
            || suffix.to_ascii_lowercase().starts_with("xn--"))
        && !matches!(
            suffix.to_ascii_lowercase().as_str(),
            "localhost"
                | "local"
                | "lan"
                | "home"
                | "internal"
                | "localdomain"
                | "corp"
                | "intranet"
                | "arpa"
                | "onion"
                | "test"
                | "invalid"
                | "example"
        )
        && s.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && matches!(url::Host::parse(s), Ok(url::Host::Domain(_)))
}

fn allowed_redirect(from: &Url, to: &Url, trusted: &[String]) -> bool {
    if !valid_url(to) {
        return false;
    }
    if from.origin() == to.origin() {
        return true;
    }
    if to.scheme() != "https" || to.port().is_some() {
        return false;
    }
    if from.host() == to.host() {
        return from.scheme() == "http" && from.port().is_none();
    }
    to.domain().is_some_and(|host| {
        valid_redirect_host(host)
            && (trusted.is_empty() || trusted.iter().any(|name| name.eq_ignore_ascii_case(host)))
    })
}

fn redirect_target(from: &Url, headers: &HeaderMap, trusted: &[String]) -> Result<Url> {
    let mut locations = headers.get_all("location").iter();
    let raw = locations
        .next()
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| anyhow!("invalid redirect"))?;
    ensure!(
        locations.next().is_none()
            && !raw.is_empty()
            && raw.len() <= MAX_LINK
            && !raw.contains(['\\', ','])
            && !raw.contains(char::is_whitespace),
        "invalid redirect"
    );
    // Check before URL normalization repairs slashes or drops empty userinfo.
    let first = raw.split(['/', '?', '#']).next().unwrap_or_default();
    let reference = if let Some((scheme, _)) = first.split_once(':') {
        ensure!(
            scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"),
            "unsafe subscription redirect"
        );
        let rest = &raw[scheme.len() + 1..];
        ensure!(rest.starts_with("//"), "invalid redirect");
        rest
    } else {
        raw
    };
    if let Some(rest) = reference.strip_prefix("//") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        ensure!(
            !authority.is_empty() && !authority.contains(['@', '%']) && !authority.ends_with(':'),
            "unsafe subscription redirect"
        );
    }
    let next = from.join(raw).map_err(|_| anyhow!("invalid redirect"))?;
    ensure!(
        allowed_redirect(from, &next, trusted),
        "unsafe subscription redirect"
    );
    Ok(next)
}

fn subscription_request(
    client: &Client,
    current: &Url,
    original: &Url,
    options: &Options,
) -> Result<reqwest::blocking::RequestBuilder> {
    let request = client
        .get(current.clone())
        .header("accept", "*/*")
        .header("accept-encoding", "gzip, deflate, identity");
    if current.origin() == original.origin() {
        return Ok(request.header("user-agent", &options.user_agent));
    }
    // A provider can supply a new signed query, but must not echo the
    // subscription query to another origin, even on a later relative hop.
    if original.query().is_some() && current.query().is_some() {
        let original_pairs: std::collections::HashSet<_> = original.query_pairs().collect();
        ensure!(
            !current
                .query_pairs()
                .any(|pair| original_pairs.contains(&pair)),
            "unsafe subscription redirect"
        );
    }
    Ok(request.header("user-agent", REDIRECT_USER_AGENT))
}

fn parse_interval_minutes(headers: &HeaderMap) -> Option<u64> {
    let raw = headers
        .get("profile-update-interval")?
        .to_str()
        .ok()?
        .trim();
    if let Ok(hours) = raw.parse::<u64>() {
        return hours.checked_mul(60);
    }
    let hours = raw.parse::<f64>().ok()?;
    if !hours.is_finite() || hours < 0.0 {
        return None;
    }
    let minutes = (hours * 60.0).round();
    (minutes.is_finite() && minutes >= 0.0 && minutes <= u64::MAX as f64).then_some(minutes as u64)
}

enum FetchOutcome {
    Ok(Downloaded),
    Retryable(anyhow::Error),
    Final(anyhow::Error),
}

fn looks_like_html(headers: &HeaderMap, text: &str) -> bool {
    if headers
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/html"))
    {
        return true;
    }
    let head = text.trim_start_matches('\u{feff}').trim_start();
    head.get(..15)
        .is_some_and(|s| s.eq_ignore_ascii_case("<!doctype html>"))
        || head
            .get(..5)
            .is_some_and(|s| s.eq_ignore_ascii_case("<html"))
}

fn fetch_and_parse(
    current: Url,
    name: Option<String>,
    options: &Options,
    cancelled: &dyn Fn() -> bool,
) -> FetchOutcome {
    let (bytes, headers, final_url) = match transfer(current, options, None, MAX_BYTES, cancelled) {
        Ok(result) => result,
        Err(err) => {
            return if matches!(
                err.downcast_ref::<TransferError>(),
                Some(TransferError::Status(400 | 403 | 406 | 418 | 422))
            ) {
                FetchOutcome::Retryable(err)
            } else {
                FetchOutcome::Final(err)
            };
        }
    };
    let h = &headers;
    let usage = usage(h);
    let web_page = h
        .get("profile-web-page-url")
        .and_then(|v| v.to_str().ok())
        .filter(|s| valid_web_page(s))
        .map(str::to_owned);
    let interval_minutes = parse_interval_minutes(h);
    let name = name.or_else(|| profile_name(h, &final_url));
    let text = match std::str::from_utf8(&bytes) {
        Ok(text) => text,
        Err(_) => return FetchOutcome::Final(anyhow!("subscription is not UTF-8")),
    };
    let yaml = match normalize(text) {
        Ok(yaml) => yaml,
        Err(err) => {
            return if looks_like_html(h, text) {
                FetchOutcome::Retryable(err)
            } else {
                FetchOutcome::Final(err)
            };
        }
    };
    FetchOutcome::Ok(Downloaded {
        yaml,
        name,
        web_page,
        usage,
        interval_minutes,
    })
}

/// Blocking I/O: call from a worker thread. Errors omit URLs and response data.
pub fn fetch(url: &str, options: &Options) -> Result<Downloaded> {
    fetch_cancellable(url, options, &|| false)
}

/// Blocking sends already underway may finish, but cancellation prevents
/// starting another request (including following a redirect).
pub fn fetch_cancellable(
    url: &str,
    options: &Options,
    cancelled: &dyn Fn() -> bool,
) -> Result<Downloaded> {
    ensure!(!cancelled(), "subscription cancelled");
    let (target, name) = parse_link(url)?;
    let mut current = parse_http(&target)?;
    if current.query().is_none()
        && let Some((path, q)) = current.path().to_string().split_once('&')
    {
        current.set_path(path);
        current.set_query(Some(q));
    }
    match fetch_and_parse(current.clone(), name.clone(), options, cancelled) {
        FetchOutcome::Ok(downloaded) => Ok(downloaded),
        FetchOutcome::Final(err) => Err(err),
        FetchOutcome::Retryable(err)
            if options.user_agent == DEFAULT_USER_AGENT && !cancelled() =>
        {
            for &ua in FALLBACK_USER_AGENTS {
                if cancelled() {
                    return Err(anyhow!("subscription cancelled"));
                }
                let fallback = Options {
                    user_agent: ua.into(),
                    ..options.clone()
                };
                if let FetchOutcome::Ok(downloaded) =
                    fetch_and_parse(current.clone(), name.clone(), &fallback, cancelled)
                {
                    return Ok(downloaded);
                }
            }
            Err(err)
        }
        FetchOutcome::Retryable(err) => Err(err),
    }
}

/// The desktop owns provider credentials. Do not derive Debug or include
/// parser diagnostics: both the URL and the headers can contain tokens.
#[derive(Clone, PartialEq, Eq)]
pub struct ProviderRequest {
    url: Url,
    user_agent: String,
    headers: HeaderMap,
    limit: usize,
}

impl ProviderRequest {
    pub fn new(
        url: &str,
        user_agent: &str,
        custom: Option<&serde_json::Value>,
        limit: usize,
    ) -> Result<Self> {
        use reqwest::header::{HeaderName, HeaderValue};
        const INVALID: &str = "Invalid HTTPS provider request";
        ensure!(
            (1..=MAX_BYTES).contains(&limit)
                && valid_web_page(url)
                && url.strip_prefix("https://").is_some_and(|rest| {
                    let host = rest.split(['/', '?']).next().unwrap_or_default();
                    !host.contains('%') && !host.ends_with(':')
                })
                && !url.contains('#'),
            INVALID
        );
        let url = parse_http(url)?;
        ensure!(url.port() != Some(0), INVALID);
        let mut headers = HeaderMap::new();
        let mut agent = None;
        if let Some(custom) = custom {
            let rows = custom
                .as_object()
                .filter(|m| m.len() <= 16)
                .ok_or_else(|| anyhow!(INVALID))?;
            let mut size = 0;
            for (key, values) in rows {
                let name = HeaderName::from_bytes(key.as_bytes()).map_err(|_| anyhow!(INVALID))?;
                let values = values
                    .as_array()
                    .filter(|a| a.len() == 1)
                    .ok_or_else(|| anyhow!(INVALID))?;
                let text = values[0].as_str().ok_or_else(|| anyhow!(INVALID))?;
                size += key.len() + text.len();
                ensure!(
                    size <= 16384 && !text.chars().any(char::is_control),
                    INVALID
                );
                let mut value = HeaderValue::from_str(text).map_err(|_| anyhow!(INVALID))?;
                if name == "user-agent" {
                    ensure!(agent.replace(text).is_none(), INVALID);
                } else {
                    ensure!(
                        matches!(
                            name.as_str(),
                            "accept" | "authorization" | "cookie" | "accept-language"
                        ) || name.as_str().starts_with("x-"),
                        INVALID
                    );
                    value.set_sensitive(true);
                    ensure!(headers.insert(name, value).is_none(), INVALID);
                }
            }
        }
        let user_agent = agent.unwrap_or(user_agent);
        ensure!(
            user_agent.len() <= 1024
                && !user_agent.chars().any(char::is_control)
                && HeaderValue::from_str(user_agent).is_ok(),
            INVALID
        );
        Ok(Self {
            url,
            user_agent: user_agent.to_owned(),
            headers,
            limit,
        })
    }

    /// No deep links, synthesized query strings, system proxy or direct
    /// fallback. A provider refresh is bound to the current core's port.
    pub fn fetch(&self, port: u16, cancelled: &dyn Fn() -> bool) -> Result<Vec<u8>> {
        ensure!(!cancelled(), "provider update cancelled");
        let options = Options {
            user_agent: self.user_agent.clone(),
            proxy: Proxy::Mihomo(port),
            ..Default::default()
        };
        Ok(transfer(
            self.url.clone(),
            &options,
            Some(&self.headers),
            self.limit,
            cancelled,
        )?
        .0)
    }
}

fn transfer(
    mut current: Url,
    options: &Options,
    headers: Option<&HeaderMap>,
    limit: usize,
    cancelled: &dyn Fn() -> bool,
) -> Result<(Vec<u8>, HeaderMap, Url)> {
    ensure!(
        (1..=3600).contains(&options.timeout_secs) && options.user_agent.len() <= 1024,
        "invalid download options"
    );
    let deadline = Instant::now() + Duration::from_secs(options.timeout_secs);
    let mut builder = Client::builder()
        .use_rustls_tls()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .referer(false)
        .tcp_keepalive(Duration::from_secs(60))
        .pool_max_idle_per_host(0)
        .connect_timeout(Duration::from_secs(options.timeout_secs.min(30)))
        .no_gzip()
        .no_brotli()
        .no_zstd()
        .no_deflate();
    match &options.proxy {
        Proxy::Direct => {}
        Proxy::Mihomo(port) => {
            ensure!(*port != 0, "invalid proxy port");
            builder = builder.proxy(
                reqwest::Proxy::all(format!("http://127.0.0.1:{port}"))
                    .map_err(|_| anyhow!("invalid proxy"))?,
            );
        }
        Proxy::System { http, https } => {
            for (secure, endpoint) in [(false, http), (true, https)] {
                let Some(address) = endpoint else { continue };
                ensure!(
                    !address.contains(['/', '?', '#', '@', '\\'])
                        && !address.contains(char::is_whitespace)
                        && address
                            .rsplit_once(':')
                            .is_some_and(|(_, p)| { p.parse::<u16>().is_ok_and(|port| port > 0) }),
                    "invalid system proxy"
                );
                let proxy = format!("http://{address}");
                let proxy = if secure {
                    reqwest::Proxy::https(proxy)
                } else {
                    reqwest::Proxy::http(proxy)
                };
                builder = builder.proxy(proxy.map_err(|_| anyhow!("invalid system proxy"))?);
            }
        }
    }
    let client = builder
        .build()
        .map_err(|_| anyhow!("invalid HTTP client options"))?;
    let original = current.clone();
    for _ in 0..=MAX_REDIRECTS {
        // A redirect can upgrade HTTP to HTTPS. Never let a missing
        // endpoint turn that second request into a direct connection.
        if let Proxy::System { http, https } = &options.proxy {
            ensure!(
                if current.scheme() == "https" {
                    https
                } else {
                    http
                }
                .is_some(),
                msgid!("Required system proxy unavailable")
            );
        }
        let mut request = subscription_request(&client, &current, &original, options)?;
        if let Some(headers) = headers {
            ensure!(
                current.origin() == original.origin(),
                "unsafe provider redirect"
            );
            request = request.headers(headers.clone());
        }
        let timeout = deadline
            .checked_duration_since(Instant::now())
            .ok_or(TransferError::Timeout)?;
        ensure!(!cancelled(), "subscription cancelled");
        let response = request.timeout(timeout).send().map_err(|e| {
            if e.is_timeout() {
                TransferError::Timeout
            } else {
                TransferError::Request
            }
        })?;
        let h = response.headers();
        if matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
            current = redirect_target(&current, h, &options.trusted_redirect_hosts)?;
            continue;
        }
        // A partial feed can still parse as a valid, shorter profile.
        if response.status() != reqwest::StatusCode::OK {
            return Err(TransferError::Status(response.status().as_u16()).into());
        }
        if h.contains_key(reqwest::header::CONTENT_RANGE) {
            return Err(TransferError::Body.into());
        }
        ensure!(
            response.content_length().unwrap_or_default() <= limit as u64,
            "subscription too large"
        );
        let headers = h.clone();
        let encoding = content_encoding(h)?;
        let bytes = bounded(response, limit, cancelled)?;
        let bytes = decode_body(encoding, bytes, limit, deadline, cancelled)?;
        ensure!(!cancelled(), "subscription cancelled");
        return Ok((bytes, headers, current));
    }
    bail!("too many redirects")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_headers_and_credentials_stay_on_the_configured_https_route() -> Result<()> {
        use serde_json::json;
        use std::{io::Write, net::TcpListener};
        let url = "https://node.invalid:8443/a?key=private";
        let custom =
            json!({"User-Agent":["custom"],"Authorization":["Bearer private"],"X-Test":["ok"]});
        let request = ProviderRequest::new(url, "default", Some(&custom), 100)?;
        assert_eq!(request.user_agent, "custom");
        assert!(request.headers["authorization"].is_sensitive());
        for invalid in [
            "http://node.invalid",
            "https://@node.invalid",
            "https://user:private@node.invalid",
            "https://node.invalid:0",
            "https://node.invalid:",
            "https://node.invalid#token",
            "https://%6eode.invalid",
            "https://node.invalid\\other",
            "clash://install-config",
        ] {
            assert!(ProviderRequest::new(invalid, "agent", None, 100).is_err());
        }
        for headers in [
            json!({"Authorization":"private"}),
            json!({"user-agent":["a"],"User-Agent":["b"]}),
            json!({"host":["private"]}),
            json!({"authorization":["a","b"]}),
            json!({"proxy-authorization":["private"]}),
            json!({"x-test":["ok\r\nprivate"]}),
            json!({"content-length":["1"]}),
            json!({"cookie":["a"],"Cookie":["b"]}),
        ] {
            let err = ProviderRequest::new(url, "default", Some(&headers), 100)
                .err()
                .unwrap();
            assert!(!format!("{err:#}").contains("private"));
        }
        assert!(ProviderRequest::new(url, "agent", None, MAX_BYTES + 1).is_err());
        assert!(request.fetch(0, &|| false).is_err());
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let port = listener.local_addr()?.port();
        listener.set_nonblocking(true)?;
        assert!(request.fetch(port, &|| true).is_err());
        assert!(listener.accept().is_err());
        listener.set_nonblocking(false)?;
        let server = std::thread::spawn(move || -> Result<()> {
            let (mut socket, _) = listener.accept()?;
            socket.set_read_timeout(Some(Duration::from_secs(3)))?;
            let mut input = Vec::new();
            let mut byte = [0];
            while !input.ends_with(b"\r\n\r\n") && input.len() < 4096 {
                socket.read_exact(&mut byte)?;
                input.push(byte[0]);
            }
            let text = std::str::from_utf8(&input)?;
            assert!(text.starts_with("CONNECT node.invalid:8443 "));
            assert!(!text.contains("private") && !text.contains("custom"));
            socket.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")?;
            Ok(())
        });
        let err = request.fetch(port, &|| false).unwrap_err();
        assert!(!format!("{err:#}").contains("private"));
        server.join().unwrap()?;
        Ok(())
    }

    #[test]
    fn redirect_policy() {
        let http = Url::parse("http://node.test").unwrap();
        let https = Url::parse("https://node.test").unwrap();
        assert!(allowed_redirect(&http, &https, &[]));
        assert!(!allowed_redirect(&https, &http, &[]));
        for target in [
            "https://user@node.test",
            "https://node.test:444",
            "https://other.test",
        ] {
            assert!(!allowed_redirect(&https, &Url::parse(target).unwrap(), &[]));
        }
    }

    #[test]
    fn only_exact_public_dns_names_can_be_trusted() {
        assert!(valid_redirect_host("CDN-1.example.com"));
        for bad in [
            "localhost",
            "foo.localhost",
            "proxy.local",
            "router.lan",
            "host.home.arpa",
            "service.internal",
            "node",
            "127.0.0.1",
            "127.1",
            "0x7f.0x1",
            "[::1]",
            "a..com",
            ".example.com",
            "a.com.",
            "-a.com",
            "a-.com",
            "a_b.com",
            "*.example.com",
            "a.com:443",
            "a.com/path",
            "https://a.com",
            "user@a.com",
            " a.com",
        ] {
            assert!(!valid_redirect_host(bad), "{bad}");
        }
        assert!(!valid_redirect_host(&format!("{}.com", "a".repeat(64))));
        assert!(!valid_redirect_host(&format!("{}com", "a.".repeat(127))));
    }

    #[test]
    fn trusted_redirects_require_unambiguous_https_authorities() {
        let source = Url::parse("https://source.example.com/feed?token=secret").unwrap();
        let trusted = [
            "CDN.example.com".into(),
            "*.example.com".into(),
            "127.0.0.1".into(),
            "node.local".into(),
        ];
        let resolve = |raw: &str, hosts: &[String]| {
            let mut headers = HeaderMap::new();
            headers.insert("location", raw.parse().unwrap());
            redirect_target(&source, &headers, hosts)
        };
        for target in ["https://cdn.example.com:443/path", "//cdn.example.com/path"] {
            assert_eq!(
                resolve(target, &[]).unwrap().as_str(),
                "https://cdn.example.com/path"
            );
            assert_eq!(
                resolve(target, &trusted).unwrap().as_str(),
                "https://cdn.example.com/path"
            );
        }
        assert!(resolve("https://other.example.com/path", &trusted).is_err());
        assert!(resolve("https://other.test/path", &[]).is_err());
        assert!(resolve("https://node.local/path", &[]).is_err());
        assert!(resolve("https://127.0.0.1/path", &[]).is_err());
        for target in [
            "",
            "http://cdn.example.com",
            "https://cdn.example.com:8443",
            "https://child.cdn.example.com",
            "https://cdn.example.com.evil.com",
            "https://127.0.0.1",
            "https://node.local",
            "https://@cdn.example.com",
            "//user@cdn.example.com",
            "https:///cdn.example.com",
            "///cdn.example.com",
            "https:cdn.example.com",
            "https://cdn.example.com:",
            "https://%63dn.example.com",
            "https://cdn.example.com\\@evil.com",
            "/one,https://cdn.example.com",
        ] {
            assert!(resolve(target, &trusted).is_err(), "{target}");
        }
    }

    #[test]
    fn new_origins_get_fresh_requests_even_on_later_relative_hops() {
        let client = Client::builder().no_proxy().build().unwrap();
        let options = Options {
            user_agent: "private-agent".into(),
            ..Default::default()
        };
        let source = Url::parse("http://source.example.com/feed?token=secret").unwrap();
        for host in ["source.example.com", "cdn.example.com"] {
            let target = Url::parse(&format!("https://{host}/new?signature=abc")).unwrap();
            for url in [&target, &target.join("/final").unwrap()] {
                let request = subscription_request(&client, url, &source, &options)
                    .unwrap()
                    .build()
                    .unwrap();
                assert_eq!(request.url(), url);
                assert_eq!(
                    request
                        .headers()
                        .get("user-agent")
                        .and_then(|v| v.to_str().ok()),
                    Some(REDIRECT_USER_AGENT)
                );
                for header in ["referer", "authorization", "cookie"] {
                    assert!(!request.headers().contains_key(header), "{header}");
                }
            }
            let echo = target.join("?other=x&token=%73ecret").unwrap();
            assert!(subscription_request(&client, &echo, &source, &options).is_err());
        }
    }

    #[test]
    fn decoded_body_is_bounded_even_without_content_length() {
        assert!(bounded(std::io::repeat(0), MAX_BYTES, &|| false).is_err());
    }

    #[test]
    fn revocation_and_limits_apply_during_body_reads_and_decompression() -> Result<()> {
        use std::{cell::Cell, io::Write};
        let plain = vec![42; 65536];
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gzip.write_all(&plain)?;
        let wire = gzip.finish()?;
        let decode = || flate2::read::MultiGzDecoder::new(&wire[..]);
        assert_eq!(bounded(decode(), plain.len(), &|| false)?, plain);
        assert!(bounded(decode(), plain.len() - 1, &|| false).is_err());
        for mut input in [Box::new(&plain[..]) as Box<dyn Read>, Box::new(decode())] {
            let first = Cell::new(true);
            let error = bounded(&mut input, plain.len(), &|| !first.replace(false)).unwrap_err();
            assert_eq!(error.to_string(), "subscription cancelled");
            assert!(input.read(&mut [0; 1])? > 0);
        }
        let mut headers = HeaderMap::new();
        assert_eq!(content_encoding(&headers)?, Encoding::Identity);
        for (value, expected) in [
            ("GZip", Encoding::Gzip),
            ("identity", Encoding::Identity),
            ("deflate", Encoding::Deflate),
            ("DeFlAtE", Encoding::Deflate),
            (" deflate \t", Encoding::Deflate),
        ] {
            headers.insert("content-encoding", value.parse()?);
            assert_eq!(content_encoding(&headers)?, expected, "value: {value:?}");
        }
        headers.insert("content-encoding", "br".parse()?);
        assert!(content_encoding(&headers).is_err());
        headers.insert("content-encoding", "GZip".parse()?);
        headers.append("content-encoding", "identity".parse()?);
        assert!(content_encoding(&headers).is_err());
        headers.insert("content-encoding", "gzip, identity".parse()?);
        assert!(content_encoding(&headers).is_err());
        headers.insert("content-encoding", "deflate, identity".parse()?);
        assert!(content_encoding(&headers).is_err());
        Ok(())
    }

    #[test]
    fn deflate_decoding_supports_zlib_and_raw_with_strict_limits() -> Result<()> {
        use std::{cell::Cell, io::Write};
        let deadline = Instant::now() + Duration::from_secs(5);
        let plain = vec![42u8; 65536];

        let mut zlib = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        zlib.write_all(&plain)?;
        let zlib_wire = zlib.finish()?;

        let mut raw =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        raw.write_all(&plain)?;
        let raw_wire = raw.finish()?;

        for (name, wire) in [("zlib", &zlib_wire), ("raw", &raw_wire)] {
            let decoded = decode_body(
                Encoding::Deflate,
                wire.clone(),
                plain.len(),
                deadline,
                &|| false,
            )?;
            assert_eq!(decoded, plain, "{name}");

            let err = decode_body(
                Encoding::Deflate,
                wire.clone(),
                plain.len() - 1,
                deadline,
                &|| false,
            )
            .unwrap_err();
            assert_eq!(err.to_string(), "subscription too large", "{name}");

            let mut with_trailing = wire.clone();
            with_trailing.push(0x00);
            let err = decode_body(
                Encoding::Deflate,
                with_trailing,
                plain.len(),
                deadline,
                &|| false,
            )
            .unwrap_err();
            assert!(
                matches!(
                    err.downcast_ref::<TransferError>(),
                    Some(TransferError::Body)
                ),
                "{name}: {err:#}"
            );

            let truncated = wire[..wire.len() / 2].to_vec();
            let err = decode_body(Encoding::Deflate, truncated, plain.len(), deadline, &|| {
                false
            })
            .unwrap_err();
            assert!(
                matches!(
                    err.downcast_ref::<TransferError>(),
                    Some(TransferError::Body)
                ),
                "{name}: {err:#}"
            );
        }

        // Valid empty raw deflate payload succeeds; garbage and empty inputs fail.
        let mut empty_raw =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        empty_raw.write_all(&[])?;
        let empty_raw_wire = empty_raw.finish()?;
        assert_eq!(
            decode_body(Encoding::Deflate, empty_raw_wire, 64, deadline, &|| false)?,
            Vec::<u8>::new()
        );
        for corrupt in [Vec::new(), vec![0x78, 0x9c, 0x03], b"not deflate".to_vec()] {
            let err = decode_body(Encoding::Deflate, corrupt, 64, deadline, &|| false).unwrap_err();
            assert!(
                matches!(
                    err.downcast_ref::<TransferError>(),
                    Some(TransferError::Body)
                ),
                "{err:#}"
            );
        }

        // Cancellation and expired deadline stop deflate decoding.
        let first = Cell::new(true);
        let cancelled = decode_body(
            Encoding::Deflate,
            zlib_wire.clone(),
            plain.len(),
            deadline,
            &|| !first.replace(false),
        )
        .unwrap_err();
        assert_eq!(cancelled.to_string(), "subscription cancelled");

        let expired = Instant::now() - Duration::from_secs(1);
        let timed_out =
            decode_body(Encoding::Deflate, raw_wire, plain.len(), expired, &|| false).unwrap_err();
        assert!(matches!(
            timed_out.downcast_ref::<TransferError>(),
            Some(TransferError::Timeout)
        ));

        let client = Client::builder().no_proxy().build()?;
        let url = Url::parse("https://source.example.com/feed")?;
        let request = subscription_request(&client, &url, &url, &Options::default())?.build()?;
        assert_eq!(
            request
                .headers()
                .get("user-agent")
                .and_then(|v| v.to_str().ok()),
            Some(DEFAULT_USER_AGENT)
        );
        assert_eq!(
            request
                .headers()
                .get("accept-encoding")
                .and_then(|v| v.to_str().ok()),
            Some("gzip, deflate, identity")
        );
        Ok(())
    }

    #[test]
    fn default_user_agent_falls_back_to_mihomo_on_403_only() -> Result<()> {
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpListener;
        use std::thread;

        let body = "proxies:\n  - {name: HK, type: ss, server: 1.2.3.4, port: 443, cipher: aes-128-gcm, password: p}\n";
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let server = thread::spawn(move || -> Vec<String> {
            let mut seen = Vec::new();
            for _ in 0..3 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut ua = String::new();
                let mut reader = BufReader::new(&stream);
                let mut line = String::new();
                while reader.read_line(&mut line).unwrap_or(0) > 0 {
                    if line == "\r\n" || line == "\n" {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':')
                        && k.eq_ignore_ascii_case("user-agent")
                    {
                        ua = v.trim().to_owned();
                    }
                    line.clear();
                }
                seen.push(ua.clone());
                let response = if ua == FALLBACK_USER_AGENTS[0] {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else {
                    "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_owned()
                };
                let _ = stream.write_all(response.as_bytes());
            }
            seen
        });

        let url = format!("http://{addr}/sub");
        // Default UA retries with mihomo on 403 and succeeds.
        let downloaded = fetch(&url, &Options::default())?;
        assert!(downloaded.yaml.contains("HK"));

        // Explicit custom UA does NOT silently override on 403.
        let custom = Options {
            user_agent: "custom-ua/1.0".into(),
            ..Default::default()
        };
        let err = fetch(&url, &custom)
            .err()
            .expect("custom UA should stay 403");
        assert!(matches!(
            err.downcast_ref::<TransferError>(),
            Some(TransferError::Status(403))
        ));

        let seen = server.join().unwrap();
        assert_eq!(
            seen,
            vec![DEFAULT_USER_AGENT, FALLBACK_USER_AGENTS[0], "custom-ua/1.0"]
        );
        Ok(())
    }
}
