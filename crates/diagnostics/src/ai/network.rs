use super::{Failure, Observation, Profile, Route, Target, local, regions::country};
use futures_util::future::join;
use reqwest::Client;
use serde_json::Value;
use std::{net::IpAddr, time::Instant};

const IPV4: &str = "https://ipv4.geojs.io/v1/ip/geo.json";
const IPV6: &str = "https://ipv6.geojs.io/v1/ip/geo.json";
const MAX_BODY: usize = 32 * 1024;

fn error(e: reqwest::Error) -> Failure {
    if e.is_timeout() {
        Failure::Timeout
    } else {
        Failure::Connection
    }
}

async fn body(http: &Client, url: &str) -> Result<Vec<u8>, Failure> {
    let mut response = http.get(url).send().await.map_err(error)?;
    if response.status().as_u16() != 200 {
        return Err(Failure::Status(response.status().as_u16()));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(error)? {
        if chunk.len() > MAX_BODY - bytes.len() {
            return Err(Failure::Response);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

pub(super) fn safe_text(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 192
        && !text.chars().any(|c| {
            c.is_control() || matches!(c,'\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
}

// Only the provider's observation of the caller is requested. Never send an
// IP observed on another route, or keep the provider's full response.
pub(super) fn profile(bytes: &[u8]) -> Result<Profile, Failure> {
    let data: Value = serde_json::from_slice(bytes).map_err(|_| Failure::Response)?;
    let field = |key| {
        data.pointer(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| safe_text(s))
    };
    let ip = field("/ip")
        .and_then(|s| s.parse().ok())
        .ok_or(Failure::Response)?;
    let asn = field("/isp/asn")
        .and_then(|s| s.trim_start_matches("AS").parse().ok())
        .or_else(|| data["isp"]["asn"].as_u64()?.try_into().ok())
        .filter(|&n| n > 0);
    let risk = &data["risk"];
    Ok(Profile {
        ip,
        asn,
        country: field("/location/country_code").and_then(country),
        city: field("/location/city").map(str::to_owned),
        org: field("/isp/org")
            .or_else(|| field("/isp/isp"))
            .map(str::to_owned),
        risk: risk["risk_score"]
            .as_u64()
            .filter(|&n| n <= 100)
            .map(|n| n as u8),
        datacenter: risk["is_datacenter"].as_bool(),
        vpn: risk["is_vpn"].as_bool(),
        proxy: risk["is_proxy"].as_bool(),
        tor: risk["is_tor"].as_bool(),
        mobile: risk["is_mobile"].as_bool(),
    })
}

pub(super) fn edge(bytes: &[u8]) -> Result<Observation, Failure> {
    let text = std::str::from_utf8(bytes).map_err(|_| Failure::Response)?;
    let field = |key| text.lines().find_map(|line| line.strip_prefix(key));
    let country = field("loc=").and_then(country).ok_or(Failure::Response)?;
    let ip = field("ip=").and_then(|v| v.parse().ok());
    Ok(Observation::Region { country, ip })
}

pub(super) fn family(bytes: &[u8], ipv6: bool) -> Option<String> {
    let data: Value = serde_json::from_slice(bytes).ok()?;
    let ip = data["ip"].as_str()?.parse::<IpAddr>().ok()?;
    if ip.is_ipv6() != ipv6 {
        return None;
    }
    country(data["country_code"].as_str()?)
}

pub(super) async fn observe(
    http: &Client,
    route: Route<'_>,
    target: Target,
) -> Result<Observation, Failure> {
    let host = target.host();
    match target {
        Target::Reputation => {
            let bytes = body(http, &format!("https://{host}/?format=json")).await?;
            Ok(Observation::Reputation(profile(&bytes)?))
        }
        Target::DualStack => {
            let (v4, v6) = join(body(http, IPV4), body(http, IPV6)).await;
            let a = v4.as_ref().ok().and_then(|b| family(b, false));
            let b = v6.as_ref().ok().and_then(|b| family(b, true));
            if a.is_none() && b.is_none() {
                return Err(v4.err().or_else(|| v6.err()).unwrap_or(Failure::Response));
            }
            Ok(Observation::DualStack { v4: a, v6: b })
        }
        Target::Region(_) => edge(&body(http, &format!("https://{host}/cdn-cgi/trace")).await?),
        Target::Web(_) | Target::Login(_) | Target::Api(_) => {
            let path = if matches!(target, Target::Api(_)) {
                "v1/models"
            } else {
                ""
            };
            let start = Instant::now();
            // GET response headers only. A sign-in redirect is observed, never followed.
            let response = http
                .get(format!("https://{host}/{path}"))
                .send()
                .await
                .map_err(error)?;
            Ok(Observation::Http {
                code: response.status().as_u16(),
                ms: start.elapsed().as_millis() as u64,
            })
        }
        // For CONNECT, the proxy resolves destinations. A second local DNS
        // request would leak the hostname and describe a different path.
        Target::Dns(_) if route != Route::Direct => Ok(Observation::ProxyDns),
        Target::Dns(_) => {
            let addrs = tokio::net::lookup_host((host, 443))
                .await
                .map_err(|_| Failure::Dns)?;
            let (v4, v6) = addrs.fold((false, false), |(a, b), ip| {
                (a || ip.is_ipv4(), b || ip.is_ipv6())
            });
            if !v4 && !v6 {
                return Err(Failure::Dns);
            }
            Ok(Observation::Dns { v4, v6 })
        }
        Target::Cli(_) => Ok(Observation::Cli(local::installed(host))),
        Target::ProxyEnv => Ok(Observation::ProxyEnv(local::inherited(route))),
    }
}
