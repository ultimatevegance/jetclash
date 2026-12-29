use super::*;
use futures_util::{StreamExt, stream};
use regex::Regex;
use tokio::sync::OnceCell;

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Service {
    Mainland,
    HkMcTw,
    Ios,
    Web,
    Claude,
    Gemini,
    Youtube,
    Bahamut,
    Netflix,
    Disney,
    Prime,
    Spotify,
    Tiktok,
}
use Service::*;

type Entry = (Service, &'static str, &'static str);
const SERVICES: &[Entry] = &[
    (
        Mainland,
        "Bilibili · Mainland China",
        "https://api.bilibili.com/pgc/player/web/playurl?avid=82846771&qn=0&type=&otype=json&ep_id=307247&fourk=1&fnver=0&fnval=16&module=bangumi",
    ),
    (
        HkMcTw,
        "Bilibili · HK, MO, TW",
        "https://api.bilibili.com/pgc/player/web/playurl?avid=18281381&cid=29892777&qn=0&type=&otype=json&ep_id=183799&fourk=1&fnver=0&fnval=16&module=bangumi",
    ),
    (Ios, "ChatGPT iOS", "https://ios.chat.openai.com/"),
    (
        Web,
        "ChatGPT Web",
        "https://api.openai.com/compliance/cookie_requirements",
    ),
    (Claude, "Claude", "https://claude.ai/cdn-cgi/trace"),
    (Gemini, "Gemini", "https://gemini.google.com/"),
    (
        Youtube,
        "YouTube Premium",
        "https://www.youtube.com/premium?hl=en",
    ),
    (
        Bahamut,
        "Bahamut Anime",
        "https://ani.gamer.com.tw/ajax/getdeviceid.php",
    ),
    (Netflix, "Netflix", "https://www.netflix.com/title/81280792"),
    (Disney, "Disney+", "https://www.disneyplus.com/"),
    (Prime, "Prime Video", "https://www.primevideo.com/"),
    (
        Spotify,
        "Spotify",
        "https://www.spotify.com/api/content/v1/country-selector?platform=web&format=json",
    ),
    (Tiktok, "TikTok", "https://www.tiktok.com/cdn-cgi/trace"),
];

pub fn services() -> Vec<String> {
    SERVICES
        .iter()
        .map(|(_, name, _)| name.to_string())
        .collect()
}

/// Only expose the initial host. Some checks use additional requests and
/// internal query parameters are not part of the display or search text.
pub fn media_targets() -> impl ExactSizeIterator<Item = (&'static str, &'static str)> {
    SERVICES.iter().map(|&(_, name, url)| {
        let host = url
            .strip_prefix("https://")
            .and_then(|rest| rest.split('/').next());
        (name, host.unwrap_or_default())
    })
}

/// Stable upstream default order. Individual failures remain visible in their own rows.
pub fn media<'a>(route: impl Into<Route<'a>>) -> Result<Vec<Check>> {
    let route = route.into();
    run(async {
        let http = client(route, TIMEOUT, RequestKind::Lookup)?;
        let trace = OnceCell::new();
        let tasks = SERVICES
            .iter()
            .map(|&entry| check(entry, &http, route, &trace));
        Ok(stream::iter(tasks).buffered(7).collect().await)
    })
}

/// Run just one canonical name from `services()`. Probe failures use the same
/// `error` row as the batch API; invalid names and setup failures return Err.
pub fn media_one<'a>(name: &str, route: impl Into<Route<'a>>) -> Result<Check> {
    let route = route.into();
    let &entry = SERVICES
        .iter()
        .find(|(_, candidate, _)| *candidate == name)
        .ok_or_else(|| anyhow!("Unknown service"))?;
    run(async {
        let http = client(route, TIMEOUT, RequestKind::Lookup)?;
        Ok(check(entry, &http, route, &OnceCell::new()).await)
    })
}

async fn check(
    (service, name, url): Entry,
    http: &Client,
    route: Route<'_>,
    trace: &OnceCell<String>,
) -> Check {
    let probe = probe(service, url, http, route, trace);
    let result = tokio::time::timeout(Duration::from_secs(21), probe)
        .await
        .unwrap_or_else(|_| Err(anyhow!(msgid!("Check timed out"))));
    let mut row = result.unwrap_or_else(|e| outcome("error", &e.to_string(), ""));
    row.name = name.into();
    row
}

const PAGE_LIMIT: usize = 4 * 1024 * 1024;
async fn probe(
    service: Service,
    url: &str,
    http: &Client,
    route: Route<'_>,
    trace: &OnceCell<String>,
) -> Result<Check> {
    if service == Bahamut {
        let session = client(route, TIMEOUT, RequestKind::Session)?;
        let device = fetch(session.get(url), 65536).await?;
        if device.status != 200 {
            return Ok(http_failure(device.status));
        }
        let data: Value = serde_json::from_str(&device.body).unwrap_or_default();
        let id = data["deviceid"]
            .as_str()
            .filter(|s| (1..=256).contains(&s.len()))
            .ok_or_else(|| anyhow!(msgid!("Missing device ID")))?;
        let request = session
            .get("https://ani.gamer.com.tw/ajax/token.php")
            .query(&[("adID", "89422"), ("sn", "37783"), ("device", id)]);
        let mut row = interpret(service, &fetch(request, 262144).await?);
        if row.status == "ok"
            && let Ok(page) = fetch(session.get("https://ani.gamer.com.tw/"), PAGE_LIMIT).await
            && page.status == 200
        {
            row.region = capture(&page.body, r#"data-geo="([A-Za-z]{2})""#);
        }
        return Ok(row);
    }
    let first = fetch(http.get(url), PAGE_LIMIT).await;
    if service == Tiktok {
        if let Ok(page) = &first {
            let row = interpret(service, page);
            if row.status == "blocked" {
                return Ok(row);
            }
        }
        let home = fetch(http.get("https://www.tiktok.com/"), PAGE_LIMIT).await?;
        let mut row = interpret(service, &home);
        if row.region.is_empty()
            && let Ok(page) = first
            && page.status == 200
        {
            row.region = trace_region(&page.body);
        }
        return Ok(row);
    }
    let page = first?;
    if service == Netflix {
        if matches!(page.status, 403 | 451) {
            return Ok(http_failure(page.status));
        }
        let other = fetch(
            http.get("https://www.netflix.com/title/70143836"),
            PAGE_LIMIT,
        )
        .await?;
        let mut row = netflix(&page, &other);
        if row.status == "ok"
            && row.region.is_empty()
            && let Ok(response) = http
                .get("https://www.netflix.com/title/80018499")
                .send()
                .await
            && response.status().is_success()
        {
            row.region = path_region(response.url().path());
        }
        return Ok(row);
    }
    let mut row = interpret(service, &page);
    if matches!(service, Ios | Web) {
        row.region = trace
            .get_or_init(|| async {
                match fetch(http.get("https://chat.openai.com/cdn-cgi/trace"), 65536).await {
                    Ok(trace) if trace.status == 200 => trace_region(&trace.body),
                    _ => String::new(),
                }
            })
            .await
            .clone();
    }
    Ok(row)
}

fn outcome(status: &str, detail: &str, region: &str) -> Check {
    Check {
        name: String::new(),
        status: status.into(),
        detail: detail.into(),
        region: region.into(),
    }
}

fn http_failure(status: u16) -> Check {
    outcome(
        if matches!(status, 403 | 451) {
            "blocked"
        } else {
            "error"
        },
        &format!("HTTP {status}"),
        "",
    )
}

fn capture(body: &str, pattern: &str) -> String {
    Regex::new(pattern)
        .ok()
        .and_then(|re| re.captures(body))
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_ascii_uppercase())
        .unwrap_or_default()
}

fn trace_region(body: &str) -> String {
    capture(body, r"(?m)^loc=([a-zA-Z]{2})\r?$")
}

fn path_region(path: &str) -> String {
    capture(path, r"^/([a-zA-Z]{2})(?:-|/|$)")
}

fn netflix(a: &Page, b: &Page) -> Check {
    for page in [a, b] {
        if matches!(page.status, 403 | 451) {
            return http_failure(page.status);
        }
    }
    if a.status == 404 && b.status == 404 {
        return outcome(
            "limited",
            msgid!("Both catalog titles missing; possibly originals only"),
            "",
        );
    }
    for page in [a, b] {
        if !matches!(page.status, 200 | 404) {
            return http_failure(page.status);
        }
        let text = page.body.to_ascii_lowercase();
        if page.status == 200
            && page.path.contains("/title/")
            && text.contains("netflix")
            && ![
                "access denied",
                "not available in your country",
                "page not found",
                "cf-chl-",
            ]
            .iter()
            .any(|marker| text.contains(marker))
        {
            return outcome(
                "ok",
                msgid!("Catalog title reachable"),
                &path_region(&page.path),
            );
        }
    }
    outcome("error", msgid!("Unrecognized title response"), "")
}

fn interpret(service: Service, page: &Page) -> Check {
    let body = page.body.as_str();
    let text = body.to_ascii_lowercase();
    if matches!(service, Web | Ios) {
        for (marker, detail) in [
            ("unsupported_country", msgid!("Unsupported country/region")),
            ("disallowed isp", msgid!("Disallowed ISP")),
            ("sorry, you have been blocked", msgid!("Access denied")),
        ] {
            if text.contains(marker) {
                return outcome("blocked", detail, "");
            }
        }
    }
    if page.status != 200 {
        return http_failure(page.status);
    }
    if text.contains("access denied") {
        return outcome("blocked", msgid!("Access denied"), "");
    }
    if text.contains("cf-chl-") || text.contains("<title>just a moment") {
        return outcome("error", msgid!("Browser verification required"), "");
    }
    let unknown = || outcome("error", msgid!("Unrecognized response"), "");
    let json = || serde_json::from_str::<Value>(body).unwrap_or_default();
    let regional = |region: String, blocked: &[&str]| {
        if matches!(region.as_str(), "" | "XX" | "ZZ" | "XXX" | "ZZZ") {
            unknown()
        } else if blocked.contains(&region.as_str()) {
            outcome("blocked", msgid!("Restricted region"), &region)
        } else {
            outcome("ok", msgid!("Region check only"), &region)
        }
    };
    match service {
        Mainland | HkMcTw => match json()["code"].as_i64() {
            Some(0) => outcome("ok", msgid!("Playback API accepted"), ""),
            Some(-10403) => outcome("blocked", msgid!("Regional restriction"), ""),
            _ => unknown(),
        },
        Ios if text.contains("request is not allowed. please try again later.") => {
            outcome("limited", msgid!("Endpoint reached; request refused"), "")
        }
        Web => {
            let data = json();
            if data["error"].is_null()
                && (data["requires_cookie_consent"].is_boolean()
                    || data["cookie_requirements"].is_object())
            {
                outcome("ok", msgid!("Compliance endpoint reachable"), "")
            } else {
                unknown()
            }
        }
        Claude => regional(
            trace_region(body),
            &["AF", "BY", "CN", "CU", "HK", "IR", "KP", "MO", "RU", "SY"],
        ),
        Gemini => regional(
            capture(body, r#",2,1,200,"([A-Z]{3})""#),
            &["CHN", "RUS", "BLR", "CUB", "IRN", "PRK", "SYR"],
        ),
        Youtube => {
            let mut region = capture(
                body,
                r#"id=["']country-code["'][^>]*>\s*([A-Za-z]{2,3})\s*<"#,
            );
            if region.is_empty() {
                region = capture(
                    body,
                    r#""(?:GL|countryCode|country_code)"\s*:\s*"([a-zA-Z]{2})""#,
                );
            }
            if text.contains("premium is not available in your") {
                outcome("blocked", msgid!("Premium unavailable"), &region)
            } else if text.contains("youtube premium")
                || text.contains("ad-free")
                || text.contains(r#""browseid":"spunlimited""#)
            {
                outcome("ok", msgid!("Premium offer page"), &region)
            } else {
                unknown()
            }
        }
        Bahamut => {
            let data = json();
            if data["animeSn"].as_u64() == Some(37783) || data["animeSn"] == "37783" {
                outcome("ok", msgid!("Episode available"), "")
            } else if text.contains("地區限制") || text.contains("地區無法") {
                outcome("blocked", msgid!("Regional restriction"), "")
            } else {
                unknown()
            }
        }
        Disney => {
            let region = capture(body, r#""(?:region|countryCode)"\s*:\s*"([A-Za-z]{2})""#);
            let supported = capture(body, r#""inSupportedLocation"\s*:\s*(true|false)"#);
            if page.path.contains("preview")
                || page.path.contains("unavailable")
                || supported == "FALSE"
            {
                outcome("blocked", msgid!("Disney+ unavailable"), &region)
            } else if supported == "TRUE" {
                outcome("ok", msgid!("Supported location"), &region)
            } else if !region.is_empty() {
                outcome(
                    "limited",
                    msgid!("Region detected; availability unconfirmed"),
                    &region,
                )
            } else {
                unknown()
            }
        }
        Prime => {
            let region = capture(body, r#""currentTerritory"\s*:\s*"([a-zA-Z]{2})""#);
            if body.contains("isServiceRestricted")
                && capture(body, r#""isServiceRestricted"\s*:\s*(true|false)"#) != "FALSE"
            {
                outcome("blocked", msgid!("Service restricted"), &region)
            } else {
                regional(region, &[])
            }
        }
        Spotify => {
            if text.contains("not available in your country") {
                return outcome("blocked", msgid!("Spotify unavailable"), "");
            }
            let mut region = path_region(&page.path);
            if region.is_empty() {
                region = capture(body, r#""countryCode"\s*:\s*"([a-zA-Z]{2})""#);
            }
            let data = json();
            if data.is_object() && data["error"].is_null() && !region.is_empty() {
                outcome("ok", msgid!("Country selector reachable"), &region)
            } else {
                unknown()
            }
        }
        Tiktok => {
            if text.contains("not available in your region")
                || text.contains("tiktok is not available")
            {
                outcome("blocked", msgid!("TikTok unavailable"), "")
            } else {
                regional(
                    capture(body, r#""region"\s*:\s*"([a-zA-Z]{2})(?:-[a-zA-Z]+)?""#),
                    &[],
                )
            }
        }
        _ => unknown(),
    }
}
