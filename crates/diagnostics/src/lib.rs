//! On-demand diagnostics adapted from Clash Verge Rev 2.5.3 contributors'
//! clash-verge-media-unlock and src/services/api.ts (GPL-3.0-only).
//! https://github.com/clash-verge-rev/clash-verge-rev/tree/85eb3931b9783ece4be2d6a4e0773c7807d61f2c
//! Run on a background thread outside Tokio, only on explicit user action.

use anyhow::{Result, anyhow, ensure};
use reqwest::{Client, Proxy, RequestBuilder, Url, redirect::Policy};
use serde_json::Value;
use std::time::{Duration, Instant};

macro_rules! msgid {
    ($en:literal $(,)?) => {
        $en
    };
}

mod address;
pub mod ai;
mod local;
mod unlock;
pub use address::{IP_PROVIDERS, IpInfo, ip};
pub use local::{Interface, env_script, hostname, interfaces, system_info};
pub use unlock::{media, media_one, media_targets, services};

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct Check {
    pub name: String,
    pub status: String,
    pub region: String,
    pub detail: String,
}

fn run<T>(task: impl Future<Output = Result<T>>) -> Result<T> {
    ensure!(
        tokio::runtime::Handle::try_current().is_err(),
        "Use a dedicated diagnostics thread"
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| anyhow!("Cannot start diagnostics"))?;
    let result = runtime.block_on(task);
    // A cancelled request may still have an OS DNS lookup in flight.
    runtime.shutdown_background();
    result
}

const TIMEOUT: Duration = Duration::from_secs(10);

#[cfg(test)]
mod route_tests {
    use super::*;

    #[test]
    fn legacy_routes_and_manual_endpoints() -> Result<()> {
        assert_eq!(Route::from(None).proxy(true)?, None);
        assert_eq!(
            Route::from(Some(7890)).proxy(false)?.as_deref(),
            Some("http://127.0.0.1:7890")
        );
        assert!(Route::Mihomo(0).proxy(true).is_err());
        let endpoints = ["HTTP a.invalid:80".into(), "HTTPS [::1]:8080".into()];
        let route = Route::System(&endpoints);
        assert_eq!(route.proxy(false)?.as_deref(), Some("http://a.invalid:80"));
        assert_eq!(route.proxy(true)?.as_deref(), Some("http://[::1]:8080"));
        let common = ["HTTP/HTTPS localhost:8080".into()];
        assert_eq!(
            Route::System(&common).proxy(true)?,
            Route::System(&common).proxy(false)?
        );
        Ok(())
    }

    #[test]
    fn missing_or_ambiguous_system_proxy_never_becomes_direct() {
        for entries in [
            vec![],
            vec!["HTTP localhost:80".into()],
            vec!["HTTPS".into()],
            vec!["HTTPS user@localhost:80".into()],
            vec!["HTTPS localhost:0".into()],
            vec![
                "HTTPS localhost:80".into(),
                "HTTP/HTTPS localhost:81".into(),
            ],
        ] {
            assert!(Route::System(&entries).proxy(true).is_err());
        }
    }
}

/// System endpoints come from the desktop's read-only proxy inspection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route<'a> {
    Direct,
    Mihomo(u16),
    System(&'a [String]),
}

impl From<Option<u16>> for Route<'_> {
    fn from(port: Option<u16>) -> Self {
        port.map_or(Self::Direct, Self::Mihomo)
    }
}

impl Route<'_> {
    fn proxy(self, secure: bool) -> Result<Option<String>> {
        match self {
            Self::Direct => Ok(None),
            Self::Mihomo(port) => {
                ensure!(port != 0, "Invalid proxy port");
                Ok(Some(format!("http://127.0.0.1:{port}")))
            }
            Self::System(endpoints) => {
                let scheme = if secure { "HTTPS" } else { "HTTP" };
                let mut matches = endpoints.iter().filter_map(|entry| {
                    let (kind, address) = entry.split_once(' ').unwrap_or((entry, ""));
                    (kind == scheme || kind == "HTTP/HTTPS").then_some(address)
                });
                let address = matches.next().unwrap_or_default();
                ensure!(
                    matches.next().is_none()
                        && !address.contains(['/', '?', '#', '@', '\\'])
                        && !address.contains(char::is_whitespace)
                        && address.rsplit_once(':').is_some_and(|(host, port)| {
                            !host.is_empty() && port.parse::<u16>().is_ok_and(|p| p > 0)
                        }),
                    msgid!("Required system proxy unavailable")
                );
                Ok(Some(format!("http://{address}")))
            }
        }
    }
}

enum RequestKind {
    Address,
    Ai,
    Lookup,
    Session,
    Site { secure: bool },
}

fn client(route: Route<'_>, timeout: Duration, kind: RequestKind) -> Result<Client> {
    let https_only = !matches!(kind, RequestKind::Site { .. });
    let secure = !matches!(kind, RequestKind::Site { secure: false });
    let mut builder = Client::builder()
        .no_proxy()
        .https_only(https_only)
        .cookie_store(matches!(kind, RequestKind::Session))
        .referer(false)
        .redirect(match kind {
            RequestKind::Session | RequestKind::Lookup => Policy::limited(4),
            RequestKind::Address => Policy::custom(|attempt| {
                let previous = attempt.previous();
                if previous.len() <= 4 && previous.first().is_some_and(|url| {
                    url.origin() == attempt.url().origin()
                }) {
                    attempt.follow()
                } else {
                    attempt.stop()
                }
            }),
            RequestKind::Site { .. } | RequestKind::Ai => Policy::none(),
        })
        .user_agent("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36")
        .timeout(timeout);
    if let Some(proxy) = route.proxy(secure)? {
        builder = builder.proxy(Proxy::all(proxy).map_err(|_| anyhow!("Invalid proxy"))?);
    }
    builder
        .build()
        .map_err(|_| anyhow!("Cannot initialize HTTP client"))
}

fn network_error(error: reqwest::Error) -> anyhow::Error {
    if error.is_timeout() {
        anyhow!(msgid!("Request timed out"))
    } else if error.is_connect() {
        anyhow!(msgid!("Connection or TLS failed"))
    } else {
        anyhow!(msgid!("HTTP request failed"))
    }
}

struct Page {
    status: u16,
    path: String,
    body: String,
}

async fn fetch(request: RequestBuilder, limit: usize) -> Result<Page> {
    let mut response = request.send().await.map_err(network_error)?;
    let status = response.status().as_u16();
    let path = response.url().path().to_owned();
    let mut bytes = Vec::new();
    // Count decoded bytes even when compressed or missing Content-Length.
    if status == 200 || matches!(status, 400 | 401 | 403) {
        while let Some(chunk) = response.chunk().await.map_err(network_error)? {
            ensure!(
                chunk.len() <= limit - bytes.len(),
                msgid!("Response too large")
            );
            bytes.extend_from_slice(&chunk);
        }
    }
    Ok(Page {
        status,
        path,
        body: String::from_utf8(bytes).map_err(|_| anyhow!(msgid!("Invalid response encoding")))?,
    })
}

/// Milliseconds to first successful GET response headers. No redirect or body download.
pub fn latency<'a>(url: &str, route: impl Into<Route<'a>>, timeout_ms: u64) -> Result<u64> {
    ensure!(
        (1..=60_000).contains(&timeout_ms),
        "Timeout must be 1–60000 ms"
    );
    ensure!(url.len() <= 8192, "URL too long");
    let url = Url::parse(url).map_err(|_| anyhow!("Invalid URL"))?;
    ensure!(
        matches!(url.scheme(), "http" | "https")
            && url.host().is_some()
            && url.username().is_empty()
            && url.password().is_none(),
        "Expected HTTP(S) URL without credentials"
    );
    run(async {
        let kind = RequestKind::Site {
            secure: url.scheme() == "https",
        };
        let client = client(route.into(), Duration::from_millis(timeout_ms), kind)?;
        let start = Instant::now();
        let response = client.get(url).send().await.map_err(network_error)?;
        ensure!(
            response.status().is_success(),
            "HTTP {}",
            response.status().as_u16()
        );
        Ok(start.elapsed().as_millis() as u64)
    })
}
