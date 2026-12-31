//! User-initiated JetClash release checks and signed package downloads.
mod archive;
mod download;
pub use download::{DownloadError, VerifiedUpdate, download, verify_archive};

const UPDATE_KEY: &[u8; 32] = include_bytes!("../../update-key.bin");
use serde::Deserialize;
use std::{
    cmp::Ordering,
    io::Read,
    num::NonZeroU64,
    time::{Duration, Instant},
};

const REPO: &str = "ultimatevegance/jetclash";
const OWNER_ID: u64 = 9_568_495;
const REPO_ID: u64 = 1_503_425_207;
const MAX_BODY: u64 = 1 << 20;
const MAX_NOTES: usize = 2_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Release {
    Current,
    /// The installed version is newer than this published tag.
    Ahead(String),
    Available(Offer),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    tag: String,
    notes: String,
    assets: Option<download::Assets>,
}

impl Offer {
    /// The release has metadata for a signed package on this platform.
    /// Authentication still requires a successful download.
    pub fn can_install(&self) -> bool {
        self.assets.is_some()
    }

    pub fn tag(&self) -> &str {
        &self.tag
    }

    pub fn url(&self) -> String {
        if self.assets.is_some()
            && let Some(platform) = archive::Platform::native()
        {
            return release_url(&platform.release_tag(&self.tag));
        }
        release_url(&self.tag)
    }

    /// Untrusted text. Display literally, without rendering markup or links.
    pub fn notes(&self) -> &str {
        &self.notes
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckError {
    Unavailable,
    RateLimited,
    Network,
    Invalid,
}

#[derive(Deserialize)]
struct Repository {
    id: NonZeroU64,
    full_name: String,
    owner: Owner,
    private: bool,
}

#[derive(Deserialize)]
struct Owner {
    id: u64,
}

#[derive(Deserialize)]
struct Latest {
    tag_name: String,
    html_url: String,
    draft: bool,
    prerelease: bool,
    body: Option<String>,
}

fn release_url(tag: &str) -> String {
    format!("https://github.com/{REPO}/releases/tag/{tag}")
}

impl Latest {
    fn validate(data: &[u8]) -> Result<Self, CheckError> {
        let release: Self = serde_json::from_slice(data).map_err(|_| CheckError::Invalid)?;
        if release.draft || release.prerelease || release.html_url != release_url(&release.tag_name)
        {
            return Err(CheckError::Invalid);
        }
        Ok(release)
    }
}

/// Blocking. Pass the application's `env!("CARGO_PKG_VERSION")`.
pub fn check(current: &str) -> Result<Release, CheckError> {
    check_via(current, None)
}

/// Blocking. Pass the application's `env!("CARGO_PKG_VERSION")`.
/// Routes requests through the validated HTTP/HTTPS proxy when provided.
pub fn check_via(current: &str, proxy: Option<&str>) -> Result<Release, CheckError> {
    let proxy = crate::parse_proxy(proxy).map_err(|_| CheckError::Invalid)?;
    let deadline = Instant::now() + Duration::from_secs(20);
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .https_only(true)
        .proxy(proxy)
        .max_redirects(0)
        .http_status_as_error(false)
        .build()
        .into();
    check_with(current, |url| {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or(CheckError::Network)?;
        let response = agent
            .get(url)
            .header("User-Agent", "JetClash")
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2026-03-10")
            .config()
            .timeout_global(Some(remaining))
            .build()
            .call()
            .map_err(|err| match err {
                ureq::Error::Io(_)
                | ureq::Error::Timeout(_)
                | ureq::Error::HostNotFound
                | ureq::Error::ConnectionFailed
                | ureq::Error::Tls(_)
                | ureq::Error::Rustls(_) => CheckError::Network,
                _ => CheckError::Invalid,
            })?;
        let (parts, body) = response.into_parts();
        read_response(parts.status.as_u16(), &parts.headers, body.into_reader())
    })
}

fn read_response(
    status: u16,
    headers: &ureq::http::HeaderMap,
    reader: impl Read,
) -> Result<Vec<u8>, CheckError> {
    match status {
        404 => return Err(CheckError::Unavailable),
        429 => return Err(CheckError::RateLimited),
        403 if headers.contains_key("retry-after")
            || headers
                .get("x-ratelimit-remaining")
                .is_some_and(|v| v == "0") =>
        {
            return Err(CheckError::RateLimited);
        }
        200 | 403 => {}
        _ => return Err(CheckError::Invalid),
    }
    let mut data = Vec::new();
    reader
        .take(MAX_BODY + 1)
        .read_to_end(&mut data)
        .map_err(|_| CheckError::Network)?;
    if data.is_empty() || data.len() as u64 > MAX_BODY {
        return Err(CheckError::Invalid);
    }
    if status == 403 {
        // Secondary rate limits can leave the primary quota untouched.
        #[derive(Deserialize)]
        struct ErrorBody {
            message: String,
        }
        return Err(
            if serde_json::from_slice::<ErrorBody>(&data)
                .is_ok_and(|e| e.message.to_ascii_lowercase().contains("rate limit"))
            {
                CheckError::RateLimited
            } else {
                CheckError::Invalid
            },
        );
    }
    Ok(data)
}

fn version(tag: &str) -> Result<[u64; 3], CheckError> {
    let mut parts = tag.strip_prefix('v').unwrap_or(tag).split('.');
    let mut numbers = [0; 3];
    for n in &mut numbers {
        let part = parts.next().ok_or(CheckError::Invalid)?;
        *n = part.parse().map_err(|_| CheckError::Invalid)?;
        if n.to_string() != part {
            return Err(CheckError::Invalid);
        }
    }
    if parts.next().is_some() {
        return Err(CheckError::Invalid);
    }
    Ok(numbers)
}

fn clean_notes(body: &str) -> String {
    body.split_whitespace()
        .flat_map(|word| word.chars().chain([' ']))
        .filter(|c| {
            !c.is_control()
                && !matches!(c,
                    '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
                    | '\u{2060}'..='\u{206f}' | '\u{feff}'
                )
        })
        .take(MAX_NOTES)
        .collect::<String>()
        .trim()
        .to_owned()
}

/// Evaluate cached GitHub repository and latest-release JSON. Without the
/// companion document Intel can show the release, but cannot offer a download.
/// A download independently refreshes all required metadata.
pub fn check_metadata(
    current: &str,
    repository: &[u8],
    latest: &[u8],
) -> Result<Release, CheckError> {
    let mut inputs = [repository, latest].into_iter();
    check_with(current, |_| {
        let bytes = inputs.next().ok_or(CheckError::Unavailable)?;
        if bytes.len() as u64 > MAX_BODY {
            return Err(CheckError::Invalid);
        }
        Ok(bytes.to_vec())
    })
}

fn check_with(
    current: &str,
    mut get: impl FnMut(&str) -> Result<Vec<u8>, CheckError>,
) -> Result<Release, CheckError> {
    let installed = version(current)?;
    let repo: Repository =
        serde_json::from_slice(&get(&format!("https://api.github.com/repos/{REPO}"))?)
            .map_err(|_| CheckError::Invalid)?;
    if repo.private
        || repo.full_name != REPO
        || repo.owner.id != OWNER_ID
        || repo.id.get() != REPO_ID
    {
        return Err(CheckError::Invalid);
    }
    // Bind the second request to the repository we just verified, even if renamed.
    let data = get(&format!(
        "https://api.github.com/repositories/{}/releases/latest",
        repo.id
    ))?;
    let latest = Latest::validate(&data)?;
    let published = version(&latest.tag_name)?;
    Ok(match installed.cmp(&published) {
        Ordering::Less => Release::Available(Offer {
            assets: download::Assets::for_release(&latest.tag_name, &data, get)?,
            tag: latest.tag_name,
            notes: clean_notes(latest.body.as_deref().unwrap_or_default()),
        }),
        Ordering::Equal => Release::Current,
        Ordering::Greater => Release::Ahead(latest.tag_name),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use ureq::http::HeaderMap;

    fn repository() -> Value {
        json!({"id":1503425207,"owner":{"id":9568495},"private":false,"full_name":"ultimatevegance/jetclash"})
    }

    fn latest(tag: &str) -> Value {
        json!({
            "tag_name": tag, "draft": false, "prerelease": false,
            "html_url": format!("https://github.com/ultimatevegance/jetclash/releases/tag/{tag}"),
            "body": null, "assets": [{"browser_download_url":"https://example.org/file"}]
        })
    }

    fn run(current: &str, release: Value) -> Result<Release, CheckError> {
        let mut responses = [
            (
                "https://api.github.com/repos/ultimatevegance/jetclash",
                repository(),
            ),
            (
                "https://api.github.com/repositories/1503425207/releases/latest",
                release,
            ),
        ]
        .into_iter();
        check_with(current, |url| {
            let (expected, data) = responses.next().unwrap();
            assert_eq!(url, expected);
            Ok(data.to_string().into_bytes())
        })
    }

    #[test]
    fn compares_numerically_and_preserves_original_tag() {
        assert_eq!(run("0.1.0", latest("v0.1.0")), Ok(Release::Current));
        assert_eq!(
            run("v1.0.0", latest("0.12.11")),
            Ok(Release::Ahead("0.12.11".into()))
        );
        let mut data = latest("1.10.0");
        data["body"] = json!("  Changes:\r\n\tnew\u{202e} UI\0 ");
        let Release::Available(offer) = run("1.9.99", data).unwrap() else {
            panic!()
        };
        assert_eq!(offer.tag(), "1.10.0");
        assert_eq!(
            offer.url(),
            "https://github.com/ultimatevegance/jetclash/releases/tag/1.10.0"
        );
        assert_eq!(offer.notes(), "Changes: new UI");
        assert_eq!(clean_notes(&"界".repeat(5000)).chars().count(), MAX_NOTES);
        assert!(
            matches!(run("0.0.9", latest("v0.0.10")), Ok(Release::Available(o)) if o.notes().is_empty())
        );
    }

    #[test]
    fn only_newer_stable_versions_can_request_the_intel_companion() {
        assert_eq!(run("1.0.7", latest("v1.0.7")), Ok(Release::Current));
        assert_eq!(
            run("1.0.8", latest("v1.0.7")),
            Ok(Release::Ahead("v1.0.7".into()))
        );
        assert_eq!(
            run("1.0.6", latest("v1.0.7-intel")),
            Err(CheckError::Invalid)
        );
        let Release::Available(offer) = check_metadata(
            "1.0.6",
            repository().to_string().as_bytes(),
            latest("v1.0.7").to_string().as_bytes(),
        )
        .unwrap() else {
            panic!()
        };
        assert!(!offer.can_install());
        assert_eq!(offer.url(), release_url("v1.0.7"));
    }

    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    #[test]
    fn intel_companion_must_match_repository_tag_and_publication_state() {
        let tag = "v1.0.7-intel";
        for (field, value) in [
            ("draft", json!(true)),
            ("prerelease", json!(true)),
            ("tag_name", json!("v1.0.8-intel")),
            ("html_url", json!("https://example.org")),
        ] {
            let mut companion = latest(tag);
            companion[field] = value;
            let mut inputs = [repository(), latest("v1.0.7"), companion].into_iter();
            assert_eq!(
                check_with("1.0.6", |_| Ok(inputs
                    .next()
                    .unwrap()
                    .to_string()
                    .into_bytes())),
                Err(CheckError::Invalid)
            );
        }
        let mut inputs = [repository(), latest("v1.0.7"), latest("v1.0.8-intel")].into_iter();
        assert_eq!(
            check_with("1.0.6", |_| Ok(inputs
                .next()
                .unwrap()
                .to_string()
                .into_bytes())),
            Err(CheckError::Invalid)
        );
    }

    #[test]
    fn rejects_noncanonical_inputs_before_use() {
        for tag in [
            "",
            "v1",
            "v1.0",
            "1.2.3.4",
            "vv0.1.0",
            "V1.0.0",
            "0.01.0",
            "+1.0.0",
            "1.2.-3",
            "1.0.0-rc1",
            "1.0.0+build",
            "1.2.3\n",
            "1.2.3?x",
            "1.2.3/..",
            "18446744073709551616.0.0",
        ] {
            assert_eq!(check_with(tag, |_| panic!()), Err(CheckError::Invalid));
            assert_eq!(run("0.1.0", latest(tag)), Err(CheckError::Invalid));
        }
    }

    #[test]
    fn fails_closed_on_untrusted_repository_or_metadata() {
        for (key, value) in [
            ("id", json!(0)),
            ("id", json!(42)),
            ("id", json!("42/..")),
            ("private", json!(true)),
            ("owner", json!({"id":123})),
            ("full_name", json!("ultimatevegance/JetClash")),
        ] {
            let mut repo = repository();
            repo[key] = value;
            let mut once = Some(repo.to_string().into_bytes());
            assert_eq!(
                check_with("1.0.0", |_| Ok(once.take().unwrap())),
                Err(CheckError::Invalid)
            );
        }
        for (key, value) in [
            ("draft", json!(true)),
            ("prerelease", json!(true)),
            ("draft", Value::Null),
            ("body", json!(42)),
            ("html_url", json!("https://example.org/")),
        ] {
            let mut data = latest("v1.0.0");
            data[key] = value;
            assert_eq!(run("1.0.0", data), Err(CheckError::Invalid));
        }
        assert_eq!(
            check_with("0.1.0", |_| Ok(b"{".to_vec())),
            Err(CheckError::Invalid)
        );
    }

    #[test]
    fn handles_status_limits_and_failures() {
        use CheckError::*;
        let mut headers = HeaderMap::new();
        for (status, error) in [
            (404, Unavailable),
            (429, RateLimited),
            (403, Invalid),
            (301, Invalid),
            (307, Invalid),
            (500, Invalid),
            (204, Invalid),
        ] {
            assert_eq!(read_response(status, &headers, &b"{}"[..]), Err(error));
        }
        assert_eq!(
            read_response(403, &headers, &br#"{"message":"secondary rate limit"}"#[..]),
            Err(RateLimited)
        );
        headers.insert("x-ratelimit-remaining", "0".parse().unwrap());
        assert_eq!(
            read_response(403, &headers, std::io::empty()),
            Err(RateLimited)
        );
        assert_eq!(
            read_response(200, &headers, std::io::repeat(0)),
            Err(Invalid)
        );
        assert_eq!(read_response(200, &headers, std::io::empty()), Err(Invalid));
        for error in [Network, Unavailable, RateLimited, Invalid] {
            assert_eq!(check_with("0.1.0", |_| Err(error)), Err(error));
            let mut repo = Some(repository().to_string().into_bytes());
            assert_eq!(
                check_with("0.1.0", |_| repo.take().ok_or(error)),
                Err(error)
            );
        }
    }

    #[test]
    fn rejects_invalid_proxy_before_network() {
        for bad in [
            "socks5://127.0.0.1:7890",
            "http://user:pass@127.0.0.1:7890",
            "http://127.0.0.1:0",
            "http://127.0.0.1:7890/path",
        ] {
            assert_eq!(
                check_via("0.1.0", Some(bad)),
                Err(CheckError::Invalid),
                "{bad}"
            );
        }
    }
}
