use super::{
    CheckError, Latest, Offer, REPO, REPO_ID, Release, UPDATE_KEY,
    archive::{self, Platform},
    check_via, version,
};
use crate::digest;
use DownloadError::*;
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::Deserialize;
use std::{
    io::{self, Read},
    path::Path,
    time::{Duration, Instant},
};

#[cfg(test)]
#[path = "download_tests.rs"]
mod tests;

const SUMS: &str = "SHA256SUMS.txt";
const SIG: &str = "SHA256SUMS.txt.sig";
// Keep the primary inventory identical to the one accepted by v1.0.4–v1.0.6.
// Intel has its own tag, signed manifest and exact inventory.
fn names(tag: &str, platform: Platform) -> Vec<String> {
    if matches!(platform, Platform::MacIntel) {
        return vec![
            "JetClash-engine-sources.tar.gz".into(),
            format!("JetClash-{tag}-macos-x86_64.dmg"),
            Platform::MacIntel.name(tag),
        ];
    }
    vec![
        "JetClash-engine-sources.tar.gz".into(),
        format!("JetClash-{tag}-linux-amd64.deb"),
        Platform::Linux.name(tag),
        format!("JetClash-{tag}-macos-arm64.dmg"),
        Platform::MacArm.name(tag),
        Platform::Windows.name(tag),
    ]
}

impl Platform {
    pub(super) fn release_tag(self, tag: &str) -> String {
        match self {
            Self::MacIntel => format!("{tag}-intel"),
            _ => tag.to_owned(),
        }
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum DownloadError {
    Cancelled,
    Network,
    Invalid,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct Asset {
    name: String,
    state: String,
    size: u64,
    digest: String,
    browser_download_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(super) struct Assets {
    assets: Vec<Asset>,
}

fn valid_hash(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn signed_version(tag: &str) -> Result<[u64; 3], DownloadError> {
    let published = version(tag).map_err(|_| Invalid)?;
    if !tag.starts_with('v') || published < [1, 0, 4] {
        return Err(Invalid);
    }
    Ok(published)
}

fn upgrade(current: &str, tag: &str) -> Result<(), DownloadError> {
    if signed_version(tag)? <= version(current).map_err(|_| Invalid)? {
        return Err(Invalid);
    }
    Ok(())
}

impl Assets {
    pub(super) fn for_release(
        tag: &str,
        primary: &[u8],
        mut get: impl FnMut(&str) -> Result<Vec<u8>, CheckError>,
    ) -> Result<Option<Self>, CheckError> {
        let (Some(platform), Ok(published)) = (Platform::native(), signed_version(tag)) else {
            return Ok(None);
        };
        if !matches!(platform, Platform::MacIntel) {
            return Ok(Self::parse(tag, primary, platform));
        }
        if published < [1, 0, 7] {
            return Ok(None);
        }
        let companion = platform.release_tag(tag);
        let url =
            format!("https://api.github.com/repositories/{REPO_ID}/releases/tags/{companion}");
        let data = match get(&url) {
            Err(CheckError::Unavailable) => return Ok(None),
            result => result?,
        };
        if Latest::validate(&data)?.tag_name != companion {
            return Err(CheckError::Invalid);
        }
        Ok(Self::parse(tag, &data, platform))
    }

    fn parse(tag: &str, data: &[u8], platform: Platform) -> Option<Self> {
        let mut metadata: Self = serde_json::from_slice(data).ok()?;
        let assets = &mut metadata.assets;
        let names = names(tag, platform);
        let release = platform.release_tag(tag);
        if assets.len() != names.len() + 2 {
            return None;
        }
        assets.sort_by(|a, b| a.name.cmp(&b.name));
        let mut expected = String::new();
        for (asset, name) in assets
            .iter()
            .zip(names.iter().map(String::as_str).chain([SUMS, SIG]))
        {
            let hash = asset.digest.strip_prefix("sha256:")?;
            if asset.name != name
                || asset.state != "uploaded"
                || !valid_hash(hash)
                || asset.browser_download_url
                    != format!("https://github.com/{REPO}/releases/download/{release}/{name}")
                || !(1..=archive::LIMIT).contains(&asset.size)
            {
                return None;
            }
            match name {
                SUMS => {
                    if asset.size != expected.len() as u64 || hash != digest(expected.as_bytes()) {
                        return None;
                    }
                }
                SIG => {
                    if asset.size != 64 {
                        return None;
                    }
                }
                _ => expected.push_str(&format!("{hash}  {name}\n")),
            }
        }
        Some(metadata)
    }

    fn get(&self, name: &str) -> Result<&Asset, DownloadError> {
        self.assets
            .iter()
            .find(|asset| asset.name == name)
            .ok_or(Invalid)
    }
}

/// Authenticated, native, structurally checked ZIP and its signed evidence.
pub struct VerifiedUpdate {
    tag: String,
    manifest: Vec<u8>,
    signature: Vec<u8>,
    archive: Vec<u8>,
    platform: Platform,
}

impl VerifiedUpdate {
    pub fn tag(&self) -> &str {
        &self.tag
    }
    pub fn manifest(&self) -> &[u8] {
        &self.manifest
    }
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }
    pub fn archive(&self) -> &[u8] {
        &self.archive
    }

    /// Pass an empty, caller-controlled private directory. Discard the entire
    /// staging directory on I/O failure. Retains the package's top-level folder.
    pub fn extract(&self, dest: &Path) -> io::Result<()> {
        archive::unpack(&self.archive, self.platform, Some(dest))
    }
}

struct SignedManifest<'a> {
    tag: &'a str,
    manifest: &'a [u8],
    signature: &'a [u8],
    hash: &'a str,
    platform: Platform,
}

impl<'a> SignedManifest<'a> {
    fn verify(
        current: &str,
        tag: &'a str,
        manifest: &'a [u8],
        signature: &'a [u8],
        key: &[u8],
    ) -> Result<Self, DownloadError> {
        upgrade(current, tag)?;
        let platform = Platform::native().ok_or(Invalid)?;
        if manifest.len() >= 4096 || signature.len() != 64 {
            return Err(Invalid);
        }
        let message = [
            b"JetClash update v1\n".as_slice(),
            platform.release_tag(tag).as_bytes(),
            b"\n",
            manifest,
        ]
        .concat();
        UnparsedPublicKey::new(&ED25519, key)
            .verify(&message, signature)
            .map_err(|_| Invalid)?;
        let mut lines = std::str::from_utf8(manifest)
            .map_err(|_| Invalid)?
            .split('\n');
        let mut selected = None;
        let native = platform.name(tag);
        for name in names(tag, platform) {
            let (hash, path) = lines
                .next()
                .and_then(|line| line.split_once("  "))
                .ok_or(Invalid)?;
            if !valid_hash(hash) || path != name {
                return Err(Invalid);
            }
            if path == native {
                selected = Some(hash);
            }
        }
        if lines.next() != Some("") || lines.next().is_some() {
            return Err(Invalid);
        }
        Ok(Self {
            tag,
            manifest,
            signature,
            hash: selected.ok_or(Invalid)?,
            platform,
        })
    }

    fn finish(self, archive: Vec<u8>) -> Result<VerifiedUpdate, DownloadError> {
        if archive.len() as u64 > archive::LIMIT || digest(&archive) != self.hash {
            return Err(Invalid);
        }
        archive::unpack(&archive, self.platform, None).map_err(|_| Invalid)?;
        Ok(VerifiedUpdate {
            tag: self.tag.to_owned(),
            manifest: self.manifest.to_vec(),
            signature: self.signature.to_vec(),
            archive,
            platform: self.platform,
        })
    }
}

/// Reauthenticate staged bytes without a network request.
pub fn verify_archive(
    current: &str,
    tag: &str,
    manifest: &[u8],
    signature: &[u8],
    archive: Vec<u8>,
) -> Result<VerifiedUpdate, DownloadError> {
    SignedManifest::verify(current, tag, manifest, signature, UPDATE_KEY)?.finish(archive)
}

fn redirect(location: &str) -> Result<(), DownloadError> {
    let url = crate::cdn(location).map_err(|_| Invalid)?;
    let prefix = format!("/github-production-release-asset/{REPO_ID}/");
    let id = url.path().strip_prefix(&prefix).ok_or(Invalid)?;
    if url.as_str() != location
        || id.is_empty()
        || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(Invalid);
    }
    Ok(())
}

fn fetch(agent: &ureq::Agent, url: &str, deadline: Instant) -> Result<ureq::Body, DownloadError> {
    let request = |url: &str| {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or(Network)?;
        agent
            .get(url)
            .header("User-Agent", "JetClash")
            .config()
            .timeout_global(Some(remaining))
            .build()
            .call()
            .map_err(|_| Network)
    };
    let mut response = request(url)?;
    if response.status().as_u16() == 302 {
        let mut locations = response.headers().get_all("location").iter();
        let location = locations
            .next()
            .ok_or(Invalid)?
            .to_str()
            .map_err(|_| Invalid)?;
        if locations.next().is_some() {
            return Err(Invalid);
        }
        redirect(location)?;
        response = request(location)?;
    }
    match response.status().as_u16() {
        200 => Ok(response.into_body()),
        429 | 500..=599 => Err(Network),
        _ => Err(Invalid),
    }
}

/// Blocking. Progress counts the manifest, signature and ZIP together. Returning
/// false cancels cooperatively between blocking operations. Completion is
/// reported only after signature, digest and package verification.
pub fn download(
    offer: &Offer,
    current: &str,
    proxy: Option<&str>,
    progress: impl FnMut(u64, u64) -> bool,
) -> Result<VerifiedUpdate, DownloadError> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .https_only(true)
        .proxy(crate::parse_proxy(proxy).map_err(|_| Invalid)?)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_per_read(Some(Duration::from_secs(10)))
        .timeout_connect(Some(Duration::from_secs(10)))
        .timeout_resolve(Some(Duration::from_secs(10)))
        .timeout_recv_response(Some(Duration::from_secs(20)))
        .build()
        .into();
    let deadline = Instant::now() + Duration::from_secs(300);
    transfer(
        offer,
        current,
        progress,
        || check_via(current, proxy),
        |url| Ok(fetch(&agent, url, deadline)?.into_reader()),
        deadline,
        UPDATE_KEY,
    )
}

fn transfer<R: Read>(
    offer: &Offer,
    current: &str,
    mut progress: impl FnMut(u64, u64) -> bool,
    refresh: impl FnOnce() -> Result<Release, CheckError>,
    mut get: impl FnMut(&str) -> Result<R, DownloadError>,
    deadline: Instant,
    key: &[u8],
) -> Result<VerifiedUpdate, DownloadError> {
    upgrade(current, &offer.tag)?;
    let assets = offer.assets.as_ref().ok_or(Invalid)?;
    let sums = assets.get(SUMS)?;
    let sig = assets.get(SIG)?;
    let zip = assets.get(&Platform::native().ok_or(Invalid)?.name(&offer.tag))?;
    let total = sums.size + sig.size + zip.size;
    let mut report = |received| {
        if !progress(received, total) {
            Err(Cancelled)
        } else if Instant::now() >= deadline {
            Err(Network)
        } else {
            Ok(())
        }
    };
    report(0)?;
    let latest = refresh().map_err(|error| match error {
        CheckError::Network | CheckError::RateLimited => Network,
        _ => Invalid,
    })?;
    if !matches!(latest, Release::Available(ref fresh) if fresh == offer) {
        return Err(Invalid);
    }
    let mut received = 0;
    let mut read = |asset: &Asset| {
        report(received)?;
        let mut reader = get(&asset.browser_download_url)?.take(asset.size + 1);
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(asset.size as usize)
            .map_err(|_| Invalid)?;
        let mut buf = [0; 64 << 10];
        loop {
            let n = reader.read(&mut buf).map_err(|_| Network)?;
            if n == 0 {
                break;
            }
            if bytes.len() + n > asset.size as usize {
                return Err(Invalid);
            }
            bytes.extend_from_slice(&buf[..n]);
            received += n as u64;
            if received < total {
                report(received)?;
            }
        }
        if bytes.len() as u64 != asset.size
            || (asset.name != zip.name && asset.digest != format!("sha256:{}", digest(&bytes)))
        {
            return Err(Invalid);
        }
        Ok(bytes)
    };
    let manifest = read(sums)?;
    let signature = read(sig)?;
    let signed = SignedManifest::verify(current, &offer.tag, &manifest, &signature, key)?;
    if zip.digest.strip_prefix("sha256:") != Some(signed.hash) {
        return Err(Invalid);
    }
    let update = signed.finish(read(zip)?)?;
    report(total)?;
    Ok(update)
}
