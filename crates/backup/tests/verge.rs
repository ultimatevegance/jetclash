use anyhow::Result;
use jetclash_backup::read_verge;
use std::{
    fs,
    io::{Cursor, Write},
};
use verge_zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

const FIXTURE: &[(&str, &str)] = &[
    ("profiles/R123.yaml", "proxies: []\n"),
    (
        "profiles/Script.js",
        "function main(config) { return config; }\n",
    ),
    ("profiles/Merge.yaml", "rules: []\n"),
    ("profiles/.DS_Store", "ignore"),
    ("config.yaml", "mixed-port: 7897\n"),
    (
        "verge.yaml",
        "language: zh\nwebdav_password: secret\nwebdav_username: hidden\nwebdav_url: https://example.invalid\n",
    ),
    ("dns_config.yaml", "dns:\n  enable: true\n"),
    (
        "profiles.yaml",
        "current: R123\nitems:\n  - uid: R123\n    file: R123.yaml\n",
    ),
];

fn backup(extra: Option<&str>) -> Result<Vec<u8>> {
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    zip.add_directory("profiles/", SimpleFileOptions::default())?;
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    for &(name, text) in FIXTURE {
        zip.start_file(name, options)?;
        zip.write_all(text.as_bytes())?;
    }
    if let Some(name) = extra {
        zip.start_file(name, options)?;
        zip.write_all(b"ignored")?;
    }
    Ok(zip.finish()?.into_inner())
}

#[test]
fn directory_and_upstream_layout_match() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let path = dir.join("verge.zip");
    fs::write(&path, backup(None)?)?;
    let data = read_verge(&path)?;
    assert_eq!(fs::read_dir(dir)?.count(), 1);
    assert_eq!(data.files.len(), 3);
    assert_eq!(data.files["Script.js"], FIXTURE[1].1);
    assert_eq!(data.dns.as_deref(), Some(FIXTURE[6].1));
    assert_eq!(data.profiles["current"], "R123");
    assert_eq!(data.clash["mixed-port"], 7897);
    assert_eq!(data.verge, serde_json::json!({"language":"zh"}));
    fs::create_dir(dir.join("profiles"))?;
    for &(name, text) in FIXTURE {
        fs::write(dir.join(name), text)?;
    }
    fs::write(dir.join("unrelated"), [255])?;
    let other = read_verge(dir)?;
    assert_eq!(data.files, other.files);
    assert_eq!(data.verge, other.verge);
    assert_eq!(fs::read_to_string(dir.join("verge.yaml"))?, FIXTURE[5].1);
    fs::remove_file(dir.join("dns_config.yaml"))?;
    assert!(read_verge(dir)?.dns.is_none());
    Ok(())
}

#[test]
fn zip_safety() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let path = tmp.path().join("bad.zip");
    for name in [
        "profiles/../secret.yaml",
        "profiles/bad\\file.yaml",
        "profiles/r123.yaml",
        "unexpected.yml",
        "profiles/CON.js",
    ] {
        fs::write(&path, backup(Some(name))?)?;
        assert!(read_verge(&path).is_err(), "{name}");
    }
    let bytes = backup(None)?;
    let index = bytes
        .windows(4)
        .enumerate()
        .filter(|(_, v)| *v == b"PK\x01\x02")
        .nth(1)
        .unwrap()
        .0;
    for offset in [
        index + 41,
        index + 20,
        index + 10,
        index + 46,
        bytes.len() - 12,
        bytes.len() - 6,
        100,
    ] {
        let mut bad = bytes.clone();
        bad[offset] ^= 0x20;
        fs::write(&path, bad)?;
        assert!(read_verge(&path).is_err(), "{offset}");
    }
    Ok(())
}

#[test]
fn metadata_limits_and_redaction() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    fs::write(dir.join("config.yaml"), "{}")?;
    fs::write(dir.join("verge.yaml"), "{}")?;
    let profiles = dir.join("profiles.yaml");
    for yaml in [
        "items: [{file: ../secret.yaml}]",
        "secret: [",
        "a: &foo secret\nb: *foo",
        "secret: a\nsecret: b",
    ] {
        fs::write(&profiles, yaml)?;
        let err = read_verge(dir).err().expect("unsafe metadata");
        assert!(!format!("{err:?}").contains("secret"));
    }
    fs::File::create(&profiles)?.set_len(5 << 20)?;
    assert!(read_verge(dir).is_err());
    assert!(!dir.join("profiles").exists());
    Ok(())
}

#[cfg(unix)]
#[test]
fn directory_rejects_links() -> Result<()> {
    use std::os::unix::fs::symlink;
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    for name in ["verge.yaml", "config.yaml", "profiles.yaml"] {
        fs::write(dir.join(name), "{}")?;
    }
    let profiles = dir.join("profiles");
    symlink(dir, &profiles)?;
    assert!(read_verge(dir).is_err());
    fs::remove_file(&profiles)?;
    fs::create_dir(&profiles)?;
    symlink(dir.join("verge.yaml"), profiles.join("R123.yaml"))?;
    assert!(read_verge(dir).is_err());
    fs::remove_file(profiles.join("R123.yaml"))?;
    fs::hard_link(dir.join("config.yaml"), profiles.join("R123.yaml"))?;
    assert!(read_verge(dir).is_err());
    Ok(())
}
