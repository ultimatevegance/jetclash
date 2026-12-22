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

fn backup_with_method(extra: Option<&str>, method: CompressionMethod) -> Result<Vec<u8>> {
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    zip.add_directory("profiles/", SimpleFileOptions::default())?;
    let options = SimpleFileOptions::default().compression_method(method);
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

fn backup(extra: Option<&str>) -> Result<Vec<u8>> {
    backup_with_method(extra, CompressionMethod::Stored)
}

struct RawEntry<'a> {
    name: &'a str,
    flags: u16,
    method: u16,
    crc: u32,
    uncompressed_size: u32,
    payload: Vec<u8>,
    mode: u16,
}

impl<'a> RawEntry<'a> {
    fn new(
        name: &'a str,
        flags: u16,
        method: u16,
        crc: u32,
        uncompressed_size: u32,
        payload: Vec<u8>,
        mode: u16,
    ) -> Self {
        Self {
            name,
            flags,
            method,
            crc,
            uncompressed_size,
            payload,
            mode,
        }
    }
}

fn raw_zip(entries: &[RawEntry<'_>]) -> Vec<u8> {
    let mut files = Vec::new();
    let mut dir = Vec::new();
    for entry in entries {
        let offset = files.len() as u32;
        let name_bytes = entry.name.as_bytes();
        let name_len = name_bytes.len() as u16;
        let compressed_size = entry.payload.len() as u32;
        let mut common = Vec::with_capacity(26);
        common.extend_from_slice(&20u16.to_le_bytes());
        common.extend_from_slice(&entry.flags.to_le_bytes());
        common.extend_from_slice(&entry.method.to_le_bytes());
        common.extend_from_slice(&0u32.to_le_bytes());
        common.extend_from_slice(&entry.crc.to_le_bytes());
        common.extend_from_slice(&compressed_size.to_le_bytes());
        common.extend_from_slice(&entry.uncompressed_size.to_le_bytes());
        common.extend_from_slice(&name_len.to_le_bytes());
        common.extend_from_slice(&0u16.to_le_bytes());

        files.extend_from_slice(b"PK\x03\x04");
        files.extend_from_slice(&common);
        files.extend_from_slice(name_bytes);
        files.extend_from_slice(&entry.payload);

        dir.extend_from_slice(b"PK\x01\x02");
        dir.extend_from_slice(&20u16.to_le_bytes());
        dir.extend_from_slice(&common);
        dir.extend_from_slice(&[0u8; 6]);
        dir.extend_from_slice(&((entry.mode as u32) << 16).to_le_bytes());
        dir.extend_from_slice(&offset.to_le_bytes());
        dir.extend_from_slice(name_bytes);
    }
    let dir_offset = files.len() as u32;
    let dir_len = dir.len() as u32;
    let count = entries.len() as u16;
    let mut out = files;
    out.extend_from_slice(&dir);
    out.extend_from_slice(b"PK\x05\x06\0\0\0\0");
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&dir_len.to_le_bytes());
    out.extend_from_slice(&dir_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn deflate_bytes(data: &[u8]) -> Vec<u8> {
    let mut encoder =
        flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

#[test]
fn deflated_backup_matches_stored_and_directory() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let stored_path = tmp.path().join("stored.zip");
    let deflated_path = tmp.path().join("deflated.zip");
    fs::write(
        &stored_path,
        backup_with_method(None, CompressionMethod::Stored)?,
    )?;
    fs::write(
        &deflated_path,
        backup_with_method(None, CompressionMethod::Deflated)?,
    )?;
    let stored = read_verge(&stored_path)?;
    let deflated = read_verge(&deflated_path)?;
    assert_eq!(deflated.files, stored.files);
    assert_eq!(deflated.profiles, stored.profiles);
    assert_eq!(deflated.verge, stored.verge);
    assert_eq!(deflated.clash, stored.clash);
    assert_eq!(deflated.dns, stored.dns);
    Ok(())
}

#[test]
fn deflated_safety_checks() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let path = tmp.path().join("case.zip");
    let base_entries = || {
        vec![
            RawEntry::new("profiles/", 0, 0, 0, 0, Vec::new(), 0o040000),
            RawEntry::new(
                "config.yaml",
                0x806,
                8,
                crc32fast::hash(b"mixed-port: 7897\n"),
                b"mixed-port: 7897\n".len() as u32,
                deflate_bytes(b"mixed-port: 7897\n"),
                0o100000,
            ),
            RawEntry::new(
                "verge.yaml",
                0,
                8,
                crc32fast::hash(b"language: zh\n"),
                b"language: zh\n".len() as u32,
                deflate_bytes(b"language: zh\n"),
                0o100000,
            ),
            RawEntry::new(
                "profiles.yaml",
                0,
                8,
                crc32fast::hash(b"current: R123\n"),
                b"current: R123\n".len() as u32,
                deflate_bytes(b"current: R123\n"),
                0o100000,
            ),
        ]
    };
    let write_and_read = |entries: &[RawEntry<'_>]| -> Result<_> {
        fs::write(&path, raw_zip(entries))?;
        read_verge(&path)
    };

    // Baseline with deflate level hint bits (0x0006) + UTF-8 flag (0x0800) must succeed.
    write_and_read(&base_entries())?;

    let profile_data = b"proxies: []\n";
    let profile_deflated = deflate_bytes(profile_data);
    let profile_crc = crc32fast::hash(profile_data);

    // Valid deflated profile + valid ignored file must succeed before mutating individual fields.
    let ds = b"ignore";
    let ds_deflated = deflate_bytes(ds);
    let ds_crc = crc32fast::hash(ds);
    let mut good_with_ignored = base_entries();
    good_with_ignored.push(RawEntry::new(
        "profiles/R123.yaml",
        0,
        8,
        profile_crc,
        profile_data.len() as u32,
        profile_deflated.clone(),
        0o100000,
    ));
    good_with_ignored.push(RawEntry::new(
        "profiles/.DS_Store",
        0,
        8,
        ds_crc,
        ds.len() as u32,
        ds_deflated.clone(),
        0o100000,
    ));
    assert_eq!(
        write_and_read(&good_with_ignored)?.files["R123.yaml"],
        "proxies: []\n"
    );

    // Inflated size mismatch: header claims smaller size than actual stream (zip bomb defense).
    let mut lying_small = base_entries();
    lying_small.push(RawEntry::new(
        "profiles/R123.yaml",
        0,
        8,
        profile_crc,
        (profile_data.len() - 1) as u32,
        profile_deflated.clone(),
        0o100000,
    ));
    assert!(write_and_read(&lying_small).is_err(), "lying smaller size");

    // Inflated size mismatch: header claims larger size than actual stream.
    let mut lying_large = base_entries();
    lying_large.push(RawEntry::new(
        "profiles/R123.yaml",
        0,
        8,
        profile_crc,
        (profile_data.len() + 1) as u32,
        profile_deflated.clone(),
        0o100000,
    ));
    assert!(write_and_read(&lying_large).is_err(), "lying larger size");

    // Header claims size above metadata limit before decompressing.
    let mut over_limit = base_entries();
    over_limit[1].uncompressed_size = (4 << 20) + 1;
    let err = write_and_read(&over_limit)
        .err()
        .expect("over metadata limit");
    assert!(err.to_string().contains("size limit"), "{err}");

    // CRC mismatch on deflated entry.
    let mut bad_crc = base_entries();
    bad_crc.push(RawEntry::new(
        "profiles/R123.yaml",
        0,
        8,
        profile_crc ^ 1,
        profile_data.len() as u32,
        profile_deflated.clone(),
        0o100000,
    ));
    assert!(
        write_and_read(&bad_crc).is_err(),
        "bad CRC on deflated entry"
    );

    // Unsupported compression method (12 / BZip2).
    let mut bzip2 = base_entries();
    bzip2.push(RawEntry::new(
        "profiles/R123.yaml",
        0,
        12,
        profile_crc,
        profile_data.len() as u32,
        profile_deflated.clone(),
        0o100000,
    ));
    assert!(write_and_read(&bzip2).is_err(), "unsupported method 12");

    // Trailing bytes after valid deflate stream.
    for tail in [&[0u8][..], b"junk"] {
        let mut trailing = base_entries();
        let mut payload = profile_deflated.clone();
        payload.extend_from_slice(tail);
        trailing.push(RawEntry::new(
            "profiles/R123.yaml",
            0,
            8,
            profile_crc,
            profile_data.len() as u32,
            payload,
            0o100000,
        ));
        assert!(
            write_and_read(&trailing).is_err(),
            "trailing bytes {tail:?}"
        );
    }

    // Corrupted/truncated deflate stream.
    let mut truncated = base_entries();
    truncated.push(RawEntry::new(
        "profiles/R123.yaml",
        0,
        8,
        profile_crc,
        profile_data.len() as u32,
        profile_deflated[..profile_deflated.len() - 1].to_vec(),
        0o100000,
    ));
    assert!(write_and_read(&truncated).is_err(), "truncated deflate");

    // Directory entry with deflate must be rejected.
    let mut deflated_dir = base_entries();
    deflated_dir[0].method = 8;
    deflated_dir[0].payload = deflate_bytes(b"");
    assert!(write_and_read(&deflated_dir).is_err(), "deflated directory");

    // Ignored profile file with bad CRC / trailing bytes / lying size must still be rejected.
    for (crc, size, payload) in [
        (ds_crc ^ 1, ds.len() as u32, ds_deflated.clone()),
        (ds_crc, (ds.len() - 1) as u32, ds_deflated.clone()),
        (ds_crc, ds.len() as u32, {
            let mut p = ds_deflated.clone();
            p.push(0);
            p
        }),
    ] {
        let mut bad_ignored = base_entries();
        bad_ignored.push(RawEntry::new(
            "profiles/.DS_Store",
            0,
            8,
            crc,
            size,
            payload,
            0o100000,
        ));
        assert!(
            write_and_read(&bad_ignored).is_err(),
            "bad ignored deflated file"
        );
    }

    // Deflate level hint bits must stay rejected on Stored entries.
    let mut stored_with_hint = base_entries();
    stored_with_hint[0].flags = 0x0002;
    assert!(
        write_and_read(&stored_with_hint).is_err(),
        "stored with deflate flag"
    );

    // Data descriptor flag (bit 3) must stay rejected on Deflate entries.
    let mut deflated_descriptor = base_entries();
    deflated_descriptor[1].flags |= 0x0008;
    assert!(
        write_and_read(&deflated_descriptor).is_err(),
        "deflate with data descriptor flag"
    );

    Ok(())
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
