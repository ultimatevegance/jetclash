use super::*;
use crate::app::check_with;
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use serde_json::{Value, json};
use std::io::{Cursor, Write};

const TAG: &str = "v1.0.7";
const CURRENT: &str = "1.0.4";

fn fixture_tag() -> &'static str {
    if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
        "v1.0.7-intel"
    } else {
        TAG
    }
}

fn package(files: &[(String, bool)]) -> Vec<u8> {
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (name, executable) in files {
        writer
            .start_file(name.as_str(), archive::package_options(*executable))
            .unwrap();
        writer.write_all(name.as_bytes()).unwrap();
    }
    writer.finish().unwrap().into_inner()
}

fn sign(key: &Ed25519KeyPair, manifest: &[u8]) -> Vec<u8> {
    let mut message = format!("JetClash update v1\n{}\n", fixture_tag()).into_bytes();
    message.extend_from_slice(manifest);
    key.sign(&message).as_ref().to_vec()
}

struct Fixture {
    key: Ed25519KeyPair,
    release: Value,
    sums: Vec<u8>,
    sig: Vec<u8>,
    zip: Vec<u8>,
}

impl Fixture {
    fn new() -> Self {
        let key = Ed25519KeyPair::from_pkcs8(
            Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
                .unwrap()
                .as_ref(),
        )
        .unwrap();
        let platform = Platform::native().unwrap();
        let zip = package(&platform.layout());
        let mut assets = vec![];
        let mut sums = String::new();
        let mut add = |name: &str, bytes: &[u8]| {
            assets.push(json!({"name":name,"state":"uploaded","size":bytes.len(),
                "digest":format!("sha256:{}",digest(bytes)),
                "browser_download_url":format!("https://github.com/ultimatevegance/jetclash/releases/download/{}/{name}", fixture_tag())}));
        };
        let inventory = if fixture_tag() != TAG {
            &[
                "JetClash-engine-sources.tar.gz",
                "JetClash-v1.0.7-macos-x86_64.dmg",
                "JetClash-v1.0.7-macos-x86_64.zip",
            ][..]
        } else {
            &[
                "JetClash-engine-sources.tar.gz",
                "JetClash-v1.0.7-linux-amd64.deb",
                "JetClash-v1.0.7-linux-x86_64.zip",
                "JetClash-v1.0.7-macos-arm64.dmg",
                "JetClash-v1.0.7-macos-arm64.zip",
                "JetClash-v1.0.7-windows-x86_64.zip",
            ][..]
        };
        for &name in inventory {
            let data = if name == platform.name(TAG) {
                &zip[..]
            } else {
                name.as_bytes()
            };
            add(name, data);
            sums.push_str(&format!("{}  {name}\n", digest(data)));
        }
        let sums = sums.into_bytes();
        let sig = sign(&key, &sums);
        add(SUMS, &sums);
        add(SIG, &sig);
        assets.reverse();
        let release = json!({"tag_name":fixture_tag(), "draft":false, "prerelease":false,
            "html_url":format!("https://github.com/ultimatevegance/jetclash/releases/tag/{}", fixture_tag()),
            "assets":assets});
        Self {
            key,
            release,
            sums,
            sig,
            zip,
        }
    }

    fn offer(&self) -> Offer {
        let repo = br#"{"id":1503425207,"owner":{"id":9568495},"private":false,"full_name":"ultimatevegance/jetclash"}"#;
        let Release::Available(offer) = check_with(CURRENT, |url| match url {
            "https://api.github.com/repos/ultimatevegance/jetclash" => Ok(repo.to_vec()),
            "https://api.github.com/repositories/1503425207/releases/latest"
                if fixture_tag() != TAG =>
            {
                Ok(json!({
                    "tag_name": TAG, "draft": false, "prerelease": false,
                    "html_url": format!("https://github.com/{REPO}/releases/tag/{TAG}")
                })
                .to_string()
                .into_bytes())
            }
            _ => {
                let route = if fixture_tag() != TAG {
                    "tags/v1.0.7-intel"
                } else {
                    "latest"
                };
                assert_eq!(
                    url,
                    format!("https://api.github.com/repositories/{REPO_ID}/releases/{route}")
                );
                Ok(self.release.to_string().into_bytes())
            }
        })
        .unwrap() else {
            panic!()
        };
        offer
    }

    fn run(&self, progress: impl FnMut(u64, u64) -> bool) -> Result<VerifiedUpdate, DownloadError> {
        let offer = self.offer();
        let native = Platform::native().unwrap().name(TAG);
        let mut expected = [SUMS, SIG, &native].into_iter();
        transfer(
            &offer,
            CURRENT,
            progress,
            || Ok(Release::Available(offer.clone())),
            |url| {
                let name = expected.next().unwrap();
                assert_eq!(
                    url,
                    format!(
                        "https://github.com/{REPO}/releases/download/{}/{name}",
                        fixture_tag()
                    )
                );
                Ok(match name {
                    SUMS => &self.sums[..],
                    SIG => &self.sig[..],
                    _ => &self.zip[..],
                })
            },
            Instant::now() + Duration::from_secs(30),
            self.key.public_key().as_ref(),
        )
    }
}

#[test]
fn authenticates_before_exposing_or_writing_bytes() {
    let fixture = Fixture::new();
    assert!(fixture.offer().can_install());
    assert_eq!(fixture.offer().tag(), TAG);
    assert_eq!(
        fixture.offer().url(),
        format!("https://github.com/{REPO}/releases/tag/{}", fixture_tag())
    );
    let total = (fixture.sums.len() + fixture.sig.len() + fixture.zip.len()) as u64;
    let mut seen = vec![];
    let update = fixture
        .run(|n, t| {
            assert_eq!(t, total);
            seen.push(n);
            true
        })
        .unwrap();
    assert_eq!(seen[0], 0);
    assert!(seen.is_sorted());
    assert_eq!(seen.last(), Some(&total));
    assert_eq!(seen.iter().filter(|&&n| n == total).count(), 1);
    assert_eq!(update.tag(), TAG);
    assert_eq!(update.manifest(), fixture.sums);
    assert_eq!(update.signature(), fixture.sig);
    assert_eq!(update.archive(), fixture.zip);
    assert_eq!(
        verify_archive(
            CURRENT,
            TAG,
            update.manifest(),
            update.signature(),
            fixture.zip.clone()
        )
        .err(),
        Some(Invalid)
    );
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("stage");
    assert!(update.extract(&dest).is_err());
    std::fs::create_dir(&dest).unwrap();
    #[cfg(unix)]
    {
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&dest, &link).unwrap();
        assert!(update.extract(&link).is_err());
        assert!(update.extract(&link.join("")).is_err());
        assert!(update.extract(&link.join(".")).is_err());
    }
    update.extract(&dest).unwrap();
    assert!(update.extract(&dest).is_err());
    for (name, program) in Platform::native().unwrap().layout() {
        let path = dest.join(&name);
        assert_eq!(std::fs::read(&path).unwrap(), name.as_bytes());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                path.metadata().unwrap().permissions().mode() & 0o777,
                if program { 0o755 } else { 0o644 }
            );
        }
        #[cfg(not(unix))]
        let _ = program;
    }
}

#[test]
fn invalid_inventory_disables_install_but_preserves_new_release() {
    let mut f = Fixture::new();
    let original = f.release.clone();
    for (field, value) in [
        ("name", json!(SUMS)),
        ("state", json!("starter")),
        ("size", json!(0)),
        ("size", json!(archive::LIMIT + 1)),
        ("size", json!("64")),
        ("digest", json!(null)),
        ("digest", json!(format!("sha256:{}", "A".repeat(64)))),
        ("digest", json!(format!("sha256:{}", "b".repeat(64)))),
        ("browser_download_url", json!("https://example.com/evil")),
        (
            "browser_download_url",
            original["assets"][1]["browser_download_url"].clone(),
        ),
    ] {
        f.release = original.clone();
        f.release["assets"][2][field] = value;
        assert!(!f.offer().can_install(), "{field}");
    }
    for assets in [Value::Null, json!({}), json!([]), json!([{"name":SIG}])] {
        f.release["assets"] = assets;
        let offer = f.offer();
        assert!(!offer.can_install());
        assert_eq!(
            download(&offer, CURRENT, None, |_, _| panic!()).err(),
            Some(Invalid)
        );
    }
    f.release = original;
    f.release["assets"][0]["size"] = json!(63);
    assert!(!f.offer().can_install());
    f.release["assets"][0]["size"] = json!(64);
    f.release["assets"]
        .as_array_mut()
        .unwrap()
        .push(json!({"name":"extra"}));
    assert!(!f.offer().can_install());
}

#[test]
fn a_different_mac_architecture_cannot_reuse_an_inventory() {
    let fixture = Fixture::new();
    let other = if fixture_tag() == TAG {
        Platform::MacIntel
    } else {
        Platform::MacArm
    };
    assert!(Assets::parse(TAG, fixture.release.to_string().as_bytes(), other).is_none());
    let other_tag = other.release_tag(TAG);
    let mut message = format!("JetClash update v1\n{other_tag}\n").into_bytes();
    message.extend_from_slice(&fixture.sums);
    assert!(
        SignedManifest::verify(
            CURRENT,
            TAG,
            &fixture.sums,
            fixture.key.sign(&message).as_ref(),
            fixture.key.public_key().as_ref(),
        )
        .is_err()
    );
}

#[test]
fn signed_manifest_is_exact_and_bound_to_version_and_platform() {
    let f = Fixture::new();
    let key = f.key.public_key().as_ref();
    for (current, tag) in [
        (CURRENT, "1.0.7"),
        (CURRENT, "v1.0.8"),
        (CURRENT, "v1.0.07"),
        ("1.0.7", TAG),
        ("1.0.8", TAG),
        ("bad", TAG),
    ] {
        assert!(SignedManifest::verify(current, tag, &f.sums, &f.sig, key).is_err());
    }
    assert!(signed_version("v1.0.3").is_err());
    assert!(signed_version("v1.0.4").is_ok());
    let text = std::str::from_utf8(&f.sums).unwrap();
    for bad in [
        text.trim_end().to_owned(),
        format!("{text}\n"),
        text.replace('\n', "\r\n"),
        text.replacen("  ", " ", 1),
        text.replace(".dmg", ".zip"),
        if fixture_tag() == TAG {
            text.replace("macos-arm64", "macos-x86_64")
        } else {
            text.replace("macos-x86_64", "macos-arm64")
        },
        text.replace("v1.0.7-", ""),
        text.replace("v1.0.7", "v1.0.4"),
        text.replacen(&text[..1], "A", 1),
        text.to_uppercase(),
        "x".repeat(4096),
    ] {
        assert!(
            SignedManifest::verify(
                CURRENT,
                TAG,
                bad.as_bytes(),
                &sign(&f.key, bad.as_bytes()),
                key
            )
            .is_err()
        );
    }
    for bad in [&f.sig[..63], &[0; 64], f.key.sign(&f.sums).as_ref()] {
        assert!(SignedManifest::verify(CURRENT, TAG, &f.sums, bad, key).is_err());
    }
    let signed = SignedManifest::verify(CURRENT, TAG, &f.sums, &f.sig, key).unwrap();
    assert_eq!(
        signed
            .finish(package(&Platform::Windows.layout()[..2]))
            .err(),
        Some(Invalid)
    );
}

#[test]
fn cancellation_stale_offers_and_network_errors_fail_closed() {
    let f = Fixture::new();
    let offer = f.offer();
    assert_eq!(
        download(&offer, CURRENT, None, |_, _| false).err(),
        Some(Cancelled)
    );
    assert_eq!(
        download(
            &offer,
            CURRENT,
            Some("socks5://localhost:42"),
            |_, _| panic!()
        )
        .err(),
        Some(Invalid)
    );
    assert_eq!(
        download(&offer, "1.0.7", None, |_, _| panic!()).err(),
        Some(Invalid)
    );
    for limit in [1, f.sums.len() as u64 + 1, f.sums.len() as u64 + 65] {
        assert_eq!(f.run(|n, _| n < limit).err(), Some(Cancelled));
    }
    let mut stale = offer.clone();
    stale.tag = "v1.0.8".into();
    for (result, error) in [
        (Ok(Release::Available(stale)), Invalid),
        (Ok(Release::Current), Invalid),
        (Err(CheckError::Network), Network),
    ] {
        assert_eq!(
            transfer(
                &offer,
                CURRENT,
                |_, _| true,
                || result,
                |_| -> Result<io::Empty, _> { panic!() },
                Instant::now() + Duration::from_secs(2),
                UPDATE_KEY
            )
            .err(),
            Some(error)
        );
    }
    assert_eq!(
        transfer(
            &offer,
            CURRENT,
            |_, _| true,
            || panic!(),
            |_| -> Result<io::Empty, _> { panic!() },
            Instant::now(),
            UPDATE_KEY
        )
        .err(),
        Some(Network)
    );
}

#[test]
fn detects_truncation_extra_data_and_corruption_for_each_download() {
    for i in 0..3 {
        for change in 0..3 {
            let mut f = Fixture::new();
            let data = match i {
                0 => &mut f.sums,
                1 => &mut f.sig,
                _ => &mut f.zip,
            };
            match change {
                0 => {
                    data.pop();
                }
                1 => data.push(0),
                _ => data[0] ^= 1,
            }
            assert_eq!(f.run(|_, _| true).err(), Some(Invalid), "{i} {change}");
        }
    }
}

#[test]
fn restricts_redirect_to_the_exact_repository_cdn_path() {
    let url = "https://release-assets.githubusercontent.com/github-production-release-asset/1503425207/1234-abc?sig=test";
    assert_eq!(redirect(url), Ok(()));
    for bad in [
        url.replace("https", "http"),
        url.replace("//", "//user@"),
        url.replace(".com/", ".com:9000/"),
        url.replace(".com/", ".com.evil/"),
        url.replace("1503425207", "1"),
        url.replace("1234-abc", ""),
        url.replace("1234", "../1234"),
        url.replace("1234", "%2f"),
        format!("{url}#tag"),
    ] {
        assert_eq!(redirect(&bad), Err(Invalid), "{bad}");
    }
}

#[test]
fn windows_package_requires_unix_creator_and_forward_slashes() {
    let platform = Platform::Windows;
    let files = platform.layout();
    let mut raw = package(&files);
    let central = raw.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    assert_eq!(raw[central + 5], 3);
    raw[central + 5] = 0;
    assert!(archive::unpack(&raw, platform, None).is_err());

    raw[central + 5] = 3;
    let slash = files[0].0.find('/').unwrap();
    raw[30 + slash] = b'\\';
    raw[central + 46 + slash] = b'\\';
    assert!(archive::unpack(&raw, platform, None).is_err());
}

#[test]
fn checks_all_native_layouts_and_windows_executable_modes() {
    for (platform, count) in [
        (Platform::MacArm, 14),
        (Platform::MacIntel, 14),
        (Platform::Windows, 12),
        (Platform::Linux, 11),
    ] {
        let mut files = platform.layout();
        assert_eq!(files.len(), count);
        let raw = package(&files);
        archive::unpack(&raw, platform, None).unwrap();
        files.iter_mut().for_each(|(_, exec)| *exec = false);
        assert_eq!(
            archive::unpack(&package(&files), platform, None).is_ok(),
            matches!(platform, Platform::Windows)
        );
        files = platform.layout();
        files.swap(0, 1);
        assert!(archive::unpack(&package(&files), platform, None).is_err());
        files[0].0 = "../escape".into();
        assert!(archive::unpack(&package(&files), platform, None).is_err());
        assert!(archive::unpack(&package(&files[1..]), platform, None).is_err());
    }
}

#[test]
fn even_a_signed_archive_must_match_the_native_layout() {
    let f = Fixture::new();
    let mut files = Platform::native().unwrap().layout();
    files[0].0 = "../escape".into();
    let bad = package(&files);
    let sums = String::from_utf8(f.sums)
        .unwrap()
        .replace(&digest(&f.zip), &digest(&bad));
    let sig = sign(&f.key, sums.as_bytes());
    let signed = SignedManifest::verify(
        CURRENT,
        TAG,
        sums.as_bytes(),
        &sig,
        f.key.public_key().as_ref(),
    )
    .unwrap();
    assert_eq!(signed.finish(bad).err(), Some(Invalid));
}

#[test]
fn rejects_ambiguous_oversize_and_corrupt_zip_records() {
    let platform = Platform::Linux;
    let files = platform.layout();
    let raw = package(&files);
    let central = raw.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    for offset in [
        0,
        6,
        8,
        14,
        18,
        22,
        26,
        28,
        30,
        30 + files[0].0.len() + 1,
        central + 5,
        central + 8,
        central + 40,
        central + 42,
        central + 46,
        raw.len() - 1,
    ] {
        let mut bad = raw.clone();
        bad[offset] ^= 1;
        assert!(archive::unpack(&bad, platform, None).is_err(), "{offset}");
    }
    for size in [0u32, 1, 193 << 20, u32::MAX] {
        let mut bad = raw.clone();
        bad[22..26].copy_from_slice(&size.to_le_bytes());
        bad[central + 24..central + 28].copy_from_slice(&size.to_le_bytes());
        assert!(archive::unpack(&bad, platform, None).is_err(), "{size}");
    }
    let mut crc = raw.clone();
    crc[14] ^= 1;
    crc[central + 16] ^= 1;
    assert!(archive::unpack(&crc, platform, None).is_err());
    let mut link = raw.clone();
    link[central + 40..central + 42].copy_from_slice(&0o120777u16.to_le_bytes());
    assert!(archive::unpack(&link, platform, None).is_err());
    for len in [0, 1, 21, 22, central, raw.len() - 1] {
        assert!(archive::unpack(&raw[..len], platform, None).is_err());
    }
}
