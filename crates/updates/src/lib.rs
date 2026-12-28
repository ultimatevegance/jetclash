//! User-initiated stable updates. No caller-supplied feeds, paths or executables.
pub mod app;

use anyhow::{Context, Result, anyhow, bail, ensure};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    env::consts::{ARCH, OS},
    io::{Cursor, Read},
    time::{Duration, Instant},
};

pub const BUNDLED: &str = "v1.19.35";
const LATEST: &str = "https://api.github.com/repos/MetaCubeX/mihomo/releases/latest";
const DOWNLOAD: &str = "https://github.com/MetaCubeX/mihomo/releases/download";
const MAX_ARCHIVE: u64 = 64 << 20;
pub const MAX_BINARY: u64 = 128 << 20;

pub fn version(tag: &str) -> Result<[u32; 3]> {
    let mut parts = tag
        .strip_prefix('v')
        .context("Expected stable Mihomo tag")?
        .split('.');
    let mut numbers = [0; 3];
    for n in &mut numbers {
        let s = parts.next().context("Incomplete version")?;
        *n = s.parse()?;
        ensure!(n.to_string() == s, "Noncanonical version");
    }
    ensure!(parts.next().is_none(), "Expected stable version");
    Ok(numbers)
}

fn target() -> Result<(&'static str, &'static str)> {
    let os = match OS {
        "macos" if ARCH == "aarch64" => "darwin",
        "linux" if cfg!(target_env = "gnu") => "linux",
        "windows" if cfg!(target_env = "msvc") => "windows",
        _ => bail!("Unsupported Mihomo platform"),
    };
    let arch = match ARCH {
        "aarch64" => "arm64",
        "x86_64" => {
            #[cfg(target_arch = "x86_64")]
            ensure!(
                std::is_x86_feature_detected!("sse4.2")
                    && std::is_x86_feature_detected!("popcnt")
                    && std::is_x86_feature_detected!("cmpxchg16b")
                    && std::is_x86_feature_detected!("ssse3")
                    && std::is_x86_feature_detected!("sse3")
                    && std::is_x86_feature_detected!("sse4.1"),
                "Mihomo requires amd64-v2"
            );
            "amd64"
        }
        _ => bail!("Unsupported Mihomo CPU"),
    };
    Ok((os, arch))
}

fn stem() -> Result<String> {
    let (os, arch) = target()?;
    let cpu = if arch == "amd64" { "amd64-v2" } else { arch };
    let go = if os == "darwin" { "-go122" } else { "" };
    Ok(format!("mihomo-{os}-{cpu}{go}"))
}

pub fn verify_banner(text: &str, tag: &str) -> Result<()> {
    let (os, arch) = target()?;
    ensure!(
        text.starts_with(&format!("Mihomo Meta {tag} {os} {arch} with ")),
        "Unexpected Mihomo version or platform"
    );
    Ok(())
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    html_url: String,
    assets: Vec<Asset>,
}
#[derive(Deserialize)]
struct Asset {
    name: String,
    digest: Option<String>,
    size: u64,
    state: String,
    browser_download_url: String,
}

/// Only constructed by checking GitHub's latest stable release.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offer {
    tag: String,
    size: u64,
    sha256: String,
    url: String,
}
impl Offer {
    pub fn newer_than(&self, current: &str) -> Result<bool> {
        Ok(version(&self.tag)? > version(current)?)
    }
    pub fn tag(&self) -> &str {
        &self.tag
    }
    pub fn size(&self) -> u64 {
        self.size
    }
    pub fn sha256(&self) -> &str {
        &self.sha256
    }
}
pub struct Prepared {
    tag: String,
    bytes: Vec<u8>,
}
impl Prepared {
    pub fn tag(&self) -> &str {
        &self.tag
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

pub fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn parse(data: &[u8]) -> Result<Offer> {
    let release: Release = serde_json::from_slice(data)?;
    let tag = release.tag_name;
    ensure!(
        !release.draft
            && !release.prerelease
            && version(&tag)? >= version(BUNDLED)?
            && release.html_url
                == format!("https://github.com/MetaCubeX/mihomo/releases/tag/{tag}"),
        "Untrusted or unstable Mihomo release"
    );
    let ext = if cfg!(windows) { "zip" } else { "gz" };
    let name = format!("{}-{tag}.{ext}", stem()?);
    let url = format!("{DOWNLOAD}/{tag}/{name}");
    let mut matches = release.assets.into_iter().filter(|a| a.name == name);
    let asset = matches.next().context("No supported stable Mihomo asset")?;
    ensure!(
        matches.next().is_none()
            && asset.browser_download_url == url
            && asset.state == "uploaded"
            && (1..=MAX_ARCHIVE).contains(&asset.size),
        "Invalid stable asset"
    );
    let sha256 = asset
        .digest
        .as_deref()
        .and_then(|s| s.strip_prefix("sha256:"))
        .context("Missing official SHA-256")?;
    ensure!(
        sha256.len() == 64 && sha256.bytes().all(|b| b.is_ascii_hexdigit()),
        "Invalid SHA-256"
    );
    Ok(Offer {
        tag,
        size: asset.size,
        sha256: sha256.to_ascii_lowercase(),
        url,
    })
}

fn bounded(reader: impl Read, max: u64) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    reader.take(max + 1).read_to_end(&mut data)?;
    ensure!(
        (1..=max).contains(&(data.len() as u64)),
        "Invalid Mihomo data size"
    );
    Ok(data)
}

fn cdn(location: &str) -> Result<url::Url> {
    let url = url::Url::parse(location)?;
    ensure!(
        url.scheme() == "https"
            && url.host_str() == Some("release-assets.githubusercontent.com")
            && url.port().is_none()
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none()
            && url.path().starts_with("/github-production-release-asset/"),
        "Untrusted release redirect"
    );
    Ok(url)
}

struct Transfer<'a> {
    deadline: Instant,
    cancelled: &'a dyn Fn() -> bool,
}

impl Transfer<'_> {
    fn remaining(&self) -> Result<Duration> {
        ensure!(!(self.cancelled)(), "Mihomo download cancelled");
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .context("Mihomo download timed out")
    }

    fn read(
        &self,
        reader: impl Read,
        max: u64,
        on_progress: &mut dyn FnMut(u64, u64),
    ) -> Result<Vec<u8>> {
        let mut reader = reader.take(max + 1);
        let mut data = Vec::new();
        let mut buf = [0; 32 * 1024];
        let mut last = None::<Instant>;
        loop {
            self.remaining()?;
            let result = reader.read(&mut buf);
            self.remaining()?;
            let n = match result {
                Ok(0) => break,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                other => other?,
            };
            data.extend_from_slice(&buf[..n]);
            let received = data.len() as u64;
            ensure!(received <= max, "Invalid Mihomo data size");
            if received < max && last.is_none_or(|t| t.elapsed() >= Duration::from_millis(100)) {
                on_progress(received, max);
                last = Some(Instant::now());
            }
        }
        ensure!(!data.is_empty(), "Invalid Mihomo data size");
        Ok(data)
    }
}

pub(crate) fn parse_proxy(proxy: Option<&str>) -> Result<Option<ureq::Proxy>> {
    let Some(raw) = proxy else {
        return Ok(None);
    };
    ensure!(
        !raw.is_empty()
            && raw.is_ascii()
            && !raw.bytes().any(|b| {
                b.is_ascii_control()
                    || b.is_ascii_whitespace()
                    || matches!(b, b'@' | b'?' | b'#' | b'*' | b'\\' | b'%')
            }),
        "Invalid update proxy"
    );
    let (scheme, rest) = raw
        .split_once("://")
        .ok_or_else(|| anyhow!("Invalid update proxy"))?;
    ensure!(
        matches!(scheme, "http" | "https") && !rest.contains('/'),
        "Invalid update proxy"
    );
    let (host_part, port_str) = rest
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("Invalid update proxy"))?;
    ensure!(
        !port_str.is_empty() && port_str.bytes().all(|b| b.is_ascii_digit()),
        "Invalid update proxy"
    );
    let port: u16 = port_str
        .parse()
        .map_err(|_| anyhow!("Invalid update proxy"))?;
    ensure!(
        port > 0 && port.to_string() == port_str,
        "Invalid update proxy"
    );
    let parsed = url::Url::parse(raw).map_err(|_| anyhow!("Invalid update proxy"))?;
    ensure!(
        matches!(parsed.scheme(), "http" | "https")
            && parsed.username().is_empty()
            && parsed.password().is_none()
            && parsed.query().is_none()
            && parsed.fragment().is_none()
            && parsed.path() == "/"
            && parsed.port_or_known_default() == Some(port),
        "Invalid update proxy"
    );
    let host = match parsed
        .host()
        .ok_or_else(|| anyhow!("Invalid update proxy"))?
    {
        url::Host::Ipv4(ip) => {
            ensure!(host_part == ip.to_string(), "Invalid update proxy");
            ip.to_string()
        }
        url::Host::Ipv6(ip) => {
            ensure!(
                host_part.starts_with('[') && host_part.ends_with(']'),
                "Invalid update proxy"
            );
            format!("[{ip}]")
        }
        url::Host::Domain(domain) => {
            ensure!(
                !domain.is_empty()
                    && domain.len() <= 253
                    && !domain.starts_with('.')
                    && !domain.ends_with('.')
                    && domain.split('.').all(|label| {
                        !label.is_empty()
                            && label.len() <= 63
                            && !label.starts_with('-')
                            && !label.ends_with('-')
                            && label
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    }),
                "Invalid update proxy"
            );
            domain.to_owned()
        }
    };
    let canonical = format!("{scheme}://{host}:{port}");
    let proxy = ureq::Proxy::new(&canonical).map_err(|_| anyhow!("Invalid update proxy"))?;
    Ok(Some(proxy))
}

fn fetch(
    url: &str,
    asset: bool,
    proxy: Option<ureq::Proxy>,
    transfer: &Transfer<'_>,
) -> Result<ureq::Body> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .https_only(true)
        .max_redirects(0)
        .proxy(proxy)
        .timeout_per_read(Some(Duration::from_secs(10)))
        .timeout_connect(Some(Duration::from_secs(10)))
        .timeout_resolve(Some(Duration::from_secs(10)))
        .timeout_recv_response(Some(Duration::from_secs(20)))
        .build()
        .into();
    let request = |url: &str| {
        let response = agent
            .get(url)
            .header("User-Agent", "JetClash")
            .config()
            .timeout_global(Some(transfer.remaining()?))
            .build()
            .call();
        transfer.remaining()?;
        response.map_err(|_| anyhow!("GitHub release request failed"))
    };
    let mut response = request(url)?;
    if asset && response.status().as_u16() == 302 {
        let dest = cdn(response
            .headers()
            .get("location")
            .context("Missing release redirect")?
            .to_str()?)?;
        response = request(dest.as_str())?;
    }
    ensure!(
        response.status().as_u16() == 200,
        "Unexpected GitHub release response"
    );
    Ok(response.into_body())
}

fn latest(proxy: Option<&ureq::Proxy>, transfer: &Transfer<'_>) -> Result<Offer> {
    let body = fetch(LATEST, false, proxy.cloned(), transfer)?;
    parse(&transfer.read(body.into_reader(), 4 << 20, &mut |_, _| {})?)
}

/// Blocking, for a user-requested task on the network pool.
pub fn check() -> Result<Offer> {
    check_via(None)
}

/// Blocking, for a user-requested task on the network pool.
/// Routes requests through the validated HTTP/HTTPS proxy when provided.
pub fn check_via(proxy: Option<&str>) -> Result<Offer> {
    let proxy = parse_proxy(proxy)?;
    latest(
        proxy.as_ref(),
        &Transfer {
            deadline: Instant::now() + Duration::from_secs(20),
            cancelled: &|| false,
        },
    )
}
/// Recheck the exact offer after confirmation, before fetching the archive.
pub fn download(offer: &Offer) -> Result<Prepared> {
    download_with_progress(offer, &|| false, &mut |_, _| {})
}

/// Blocking. Reports compressed bytes received and the confirmed archive size.
/// The final (size, size) follows SHA-256 verification, before unpacking.
/// Cancellation is cooperative, so an in-flight blocking operation may finish first.
pub fn download_with_progress(
    offer: &Offer,
    cancelled: &dyn Fn() -> bool,
    on_progress: &mut dyn FnMut(u64, u64),
) -> Result<Prepared> {
    download_with_progress_via(offer, None, cancelled, on_progress)
}

/// Blocking. Reports compressed bytes received and the confirmed archive size.
/// The final (size, size) follows SHA-256 verification, before unpacking.
/// Cancellation is cooperative, so an in-flight blocking operation may finish first.
/// Routes requests through the validated HTTP/HTTPS proxy when provided.
pub fn download_with_progress_via(
    offer: &Offer,
    proxy: Option<&str>,
    cancelled: &dyn Fn() -> bool,
    on_progress: &mut dyn FnMut(u64, u64),
) -> Result<Prepared> {
    let proxy = parse_proxy(proxy)?;
    let transfer = Transfer {
        deadline: Instant::now() + Duration::from_secs(120),
        cancelled,
    };
    ensure!(
        &latest(proxy.as_ref(), &transfer)? == offer && offer.newer_than(BUNDLED)?,
        "Check for stable updates again"
    );
    let body = fetch(&offer.url, true, proxy, &transfer)?;
    prepare(offer, body.into_reader(), &transfer, on_progress)
}

fn prepare(
    offer: &Offer,
    reader: impl Read,
    transfer: &Transfer<'_>,
    on_progress: &mut dyn FnMut(u64, u64),
) -> Result<Prepared> {
    let raw = transfer.read(reader, offer.size, on_progress)?;
    transfer.remaining()?;
    let valid = raw.len() as u64 == offer.size && digest(&raw) == offer.sha256;
    transfer.remaining()?;
    ensure!(valid, "Mihomo archive SHA-256 mismatch");
    on_progress(offer.size, offer.size);
    transfer.remaining()?;
    let bytes = if cfg!(windows) {
        unzip(&raw, &format!("{}.exe", stem()?))
    } else {
        gunzip(&raw, MAX_BINARY)
    };
    transfer.remaining()?;
    Ok(Prepared {
        tag: offer.tag.clone(),
        bytes: bytes?,
    })
}
fn gunzip(raw: &[u8], limit: u64) -> Result<Vec<u8>> {
    // Never materialize a gzip filename. Reject concatenation and trailing bytes.
    let mut stream = flate2::bufread::GzDecoder::new(raw);
    let bytes = bounded(&mut stream, limit)?;
    ensure!(
        stream.into_inner().is_empty(),
        "Expected a single gzip member"
    );
    Ok(bytes)
}
fn unzip(raw: &[u8], expected: &str) -> Result<Vec<u8>> {
    let mut zip = zip::ZipArchive::new(Cursor::new(raw))?;
    ensure!(
        zip.len() == 1 && !zip.has_duplicate_names() && zip.offset() == 0,
        "Expected a single Mihomo executable"
    );
    let mut entry = zip.by_index(0)?;
    // Require the local header to agree with the central directory as well.
    // The only accepted entry starts at offset zero (ZIP APPNOTE 4.3.7).
    let name_len = u16::from_le_bytes(
        raw.get(26..28)
            .context("Truncated ZIP header")?
            .try_into()?,
    ) as usize;
    ensure!(
        entry.name_raw() == expected.as_bytes()
            && raw.get(30..30 + name_len) == Some(expected.as_bytes())
            && entry.is_file()
            && !entry.is_symlink()
            && entry.header_start() == 0
            && !entry.encrypted()
            && entry
                .unix_mode()
                .is_none_or(|m| matches!(m & 0o170000, 0 | 0o100000))
            && (1..=MAX_BINARY).contains(&entry.size()),
        "Invalid Mihomo archive entry"
    );
    let size = entry.size();
    let bytes = bounded(&mut entry, size)?;
    ensure!(bytes.len() as u64 == size, "Truncated Mihomo executable");
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use std::io::Write;

    fn metadata(raw: &[u8]) -> Value {
        let [major, minor, patch] = version(BUNDLED).unwrap();
        let tag = format!("v{major}.{minor}.{}", patch + 1);
        let ext = if cfg!(windows) { "zip" } else { "gz" };
        let name = format!("{}-{tag}.{ext}", stem().unwrap());
        json!({"tag_name":tag,"draft":false,"prerelease":false,
            "html_url":format!("https://github.com/MetaCubeX/mihomo/releases/tag/{tag}"),
            "assets":[{"name":name,"digest":format!("sha256:{}",digest(raw)),
            "size":raw.len(),"state":"uploaded","browser_download_url":format!("{DOWNLOAD}/{tag}/{name}")}]})
    }
    fn offer(value: &Value) -> Result<Offer> {
        parse(&serde_json::to_vec(value)?)
    }
    #[test]
    fn require_exact_stable_asset_and_digest() {
        let valid = metadata(b"example");
        let checked = offer(&valid).unwrap();
        assert!(checked.newer_than(BUNDLED).unwrap());
        assert!(!checked.newer_than(checked.tag()).unwrap());
        for (field, value) in [
            ("/draft", json!(true)),
            ("/prerelease", json!(true)),
            ("/tag_name", json!(format!("{}-rc1", checked.tag()))),
            (
                "/html_url",
                json!(format!(
                    "https://github.com/untrusted/mihomo/releases/tag/{}",
                    checked.tag()
                )),
            ),
            ("/assets/0/digest", Value::Null),
            ("/assets/0/digest", json!("sha256:1234")),
            (
                "/assets/0/digest",
                json!(format!("sha256:{}", "g".repeat(64))),
            ),
            (
                "/assets/0/browser_download_url",
                json!("https://example.com/mihomo.gz"),
            ),
            ("/assets/0/name", json!("mihomo-other.gz")),
            ("/assets/0/state", json!("open")),
            ("/assets/0/size", json!(MAX_ARCHIVE + 1)),
            ("/assets/0/size", json!(0)),
        ] {
            let mut bad = valid.clone();
            *bad.pointer_mut(field).unwrap() = value;
            assert!(offer(&bad).is_err(), "{field}");
        }
        let mut duplicate = valid.clone();
        duplicate["assets"]
            .as_array_mut()
            .unwrap()
            .push(valid["assets"][0].clone());
        assert!(offer(&duplicate).is_err());
    }
    #[test]
    fn stable_and_native_only() {
        for bad in [
            "v1.2.3+build",
            "v01.2.3",
            "1.2.3",
            "v1.2.3/..",
            "v1.2.3-alpha",
            "v1.2",
            "v1.2.+3",
        ] {
            assert!(version(bad).is_err());
        }
        let (os, cpu) = target().unwrap();
        let banner = format!("Mihomo Meta {BUNDLED} {os} {cpu} with go1.22\n");
        verify_banner(&banner, BUNDLED).unwrap();
        assert!(verify_banner(&banner, "v1.19.2").is_err());
        assert!(verify_banner(&banner.replace(cpu, "other"), BUNDLED).is_err());
    }
    #[test]
    fn redirects_are_restricted() {
        let url = "https://release-assets.githubusercontent.com/github-production-release-asset/1/file?sig=test";
        cdn(url).unwrap();
        for bad in [
            url.replace("https", "http"),
            url.replace(".com/", ".com.example/"),
            url.replace(".com/", ".com:8443/"),
            url.replace("release-assets.", "user@release-assets."),
            url.replace("github-production-release-asset", "other"),
        ] {
            assert!(cdn(&bad).is_err());
        }
    }
    fn gzip() -> Vec<u8> {
        let mut stream = flate2::write::GzEncoder::new(Vec::new(), Default::default());
        stream.write_all(b"test").unwrap();
        stream.finish().unwrap()
    }
    fn zip(names: &[&str]) -> Vec<u8> {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for name in names {
            writer
                .start_file(*name, zip::write::SimpleFileOptions::default())
                .unwrap();
            writer.write_all(b"test").unwrap();
        }
        writer.finish().unwrap().into_inner()
    }
    #[test]
    fn single_limited_payload() {
        let gz = gzip();
        assert_eq!(gunzip(&gz, 4).unwrap(), b"test");
        assert!(gunzip(&gz, 3).is_err());
        assert!(gunzip(&gz.repeat(2), 100).is_err());
        assert!(gunzip(&gz[..gz.len() - 1], 100).is_err());
        assert_eq!(unzip(&zip(&["core.exe"]), "core.exe").unwrap(), b"test");
        let mut mismatched = zip(&["core.exe"]);
        mismatched[30] = b'/';
        assert!(unzip(&mismatched, "core.exe").is_err());
        for bad in [
            zip(&["../core.exe"]),
            zip(&["dir/core.exe"]),
            zip(&["core.exe", "other"]),
        ] {
            assert!(unzip(&bad, "core.exe").is_err());
        }
    }
    fn archive() -> Vec<u8> {
        if cfg!(windows) {
            zip(&[&format!("{}.exe", stem().unwrap())])
        } else {
            gzip()
        }
    }

    #[test]
    fn progress_counts_compressed_bytes_and_reserves_completion_for_verified_data() {
        let raw = archive();
        let checked = offer(&metadata(&raw)).unwrap();
        let transfer = Transfer {
            deadline: Instant::now() + Duration::from_secs(30),
            cancelled: &|| false,
        };
        let mut events = Vec::new();
        let reader = raw[..3].chain(&raw[3..]);
        let prepared = prepare(&checked, reader, &transfer, &mut |n, total| {
            events.push((n, total))
        })
        .unwrap();
        assert_eq!(prepared.bytes(), b"test");
        let size = raw.len() as u64;
        assert_eq!(events, [(3, size), (size, size)]);

        let mut corrupt = raw.clone();
        corrupt[0] ^= 1;
        for bad in [corrupt, raw[1..].to_vec(), raw.repeat(2)] {
            events.clear();
            let result = prepare(&checked, bad.as_slice(), &transfer, &mut |n, total| {
                events.push((n, total))
            });
            assert!(result.is_err());
            assert!(events.iter().all(|&(n, total)| n < total && total == size));
            if bad.len() == raw.len() {
                assert!(result.err().unwrap().to_string().contains("SHA-256"));
            }
        }
    }

    #[test]
    fn cancellation_stops_streaming_and_unpacking() {
        let raw = archive();
        let checked = offer(&metadata(&raw)).unwrap();
        let cancelled = std::cell::Cell::new(false);
        let transfer = Transfer {
            deadline: Instant::now() + Duration::from_secs(30),
            cancelled: &|| cancelled.get(),
        };
        for stop_at in [3, checked.size()] {
            cancelled.set(false);
            let reader = raw[..3].chain(&raw[3..]);
            let result = prepare(&checked, reader, &transfer, &mut |n, _| {
                assert!(!cancelled.get());
                cancelled.set(n == stop_at);
            });
            assert!(result.err().unwrap().to_string().contains("cancelled"));
        }
    }

    #[test]
    fn expired_deadline_prevents_reading() {
        let transfer = Transfer {
            deadline: Instant::now(),
            cancelled: &|| false,
        };
        let mut input = &b"test"[..];
        assert!(transfer.read(&mut input, 5, &mut |_, _| panic!()).is_err());
        assert_eq!(input, b"test");
    }

    #[test]
    fn proxy_validation_allows_only_clean_http_or_https_endpoints() {
        assert!(parse_proxy(None).unwrap().is_none());
        for valid in [
            "http://127.0.0.1:7890",
            "http://192.168.1.10:8080",
            "http://[::1]:7890",
            "http://[0:0:0:0:0:0:0:1]:7890",
            "http://localhost:7890",
            "http://proxy.internal:80",
            "https://proxy.example.com:443",
            "https://my-proxy.local:8443",
        ] {
            assert!(parse_proxy(Some(valid)).unwrap().is_some(), "{valid}");
        }
        for invalid in [
            "",
            "127.0.0.1:7890",
            "http://127.0.0.1",
            "http://127.0.0.1:",
            "http://:7890",
            "http://[::1]",
            "http://127.0.0.1:0",
            "http://127.0.0.1:080",
            "http://127.0.0.1:65536",
            "http://0177.0.0.1:7890",
            "http://127.1:7890",
            "HTTP://127.0.0.1:7890",
            "socks5://127.0.0.1:7890",
            "socks4://127.0.0.1:7890",
            "socks5h://127.0.0.1:7890",
            "ftp://127.0.0.1:21",
            "http://user:pass@127.0.0.1:7890",
            "http://user@127.0.0.1:7890",
            "http://@127.0.0.1:7890",
            "http://127.0.0.1:7890/",
            "http://127.0.0.1:7890/path",
            "http://127.0.0.1:7890?a=1",
            "http://127.0.0.1:7890#frag",
            "http://127.0.0.1:7890\n",
            "http://127.0.0.1:7890\r\n",
            "http:// 127.0.0.1:7890",
            " http://127.0.0.1:7890",
            "http://*:7890",
            "http://*.example.com:7890",
            "http://bad_host:7890",
            "http://-bad:7890",
            "http://bad.:7890",
            "http://127.0.0.1:7890%2f",
            "http://127.0.0.1:7890\\",
        ] {
            let err = parse_proxy(Some(invalid)).unwrap_err();
            assert!(
                !err.to_string().contains("user") && !err.to_string().contains("pass"),
                "{invalid}: {err}"
            );
        }
    }
}
