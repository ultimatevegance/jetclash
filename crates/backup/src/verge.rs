//! Read-only Clash Verge Rev 2.5.3 migration. All returned data is untrusted;
//! in particular, script strings are never executed and URLs are never fetched.
use crate::local;
use anyhow::{Result, anyhow, ensure};
use serde_json::Value;
use std::{
    collections::{BTreeMap, HashSet},
    path::Path,
};

pub struct VergeData {
    pub profiles: Value,
    pub verge: Value,
    pub clash: Value,
    pub dns: Option<String>,
    pub files: BTreeMap<String, String>,
}

const ROOT: [&str; 4] = [
    "profiles.yaml",
    "verge.yaml",
    "config.yaml",
    "dns_config.yaml",
];
const TOTAL: usize = 64 << 20;
const METADATA: usize = 4 << 20;
const PROFILE: usize = 32 << 20;
const COUNT: usize = 4096;
const INVALID: &str = "invalid migration archive";

fn profile_name(name: &str) -> bool {
    let Some((stem, extension)) = name.rsplit_once('.') else {
        return false;
    };
    matches!(extension, "yaml" | "yml" | "js")
        && name.len() <= 160
        && !stem.is_empty()
        && stem
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        && !matches!(
            stem.to_ascii_uppercase().as_bytes(),
            b"CON"
                | b"PRN"
                | b"AUX"
                | b"NUL"
                | [b'C', b'O', b'M', b'1'..=b'9']
                | [b'L', b'P', b'T', b'1'..=b'9']
        )
}

fn metadata(text: &str) -> Result<Value> {
    let options = serde_saphyr::options! {
        strict_booleans: true,
        legacy_octal_numbers: true,
        budget: serde_saphyr::budget! {
            max_depth: 48,
            max_nodes: 150_000,
            max_events: 300_000,
            max_total_scalar_bytes: METADATA,
            max_aliases: 0,
            max_anchors: 0,
            max_documents: 1,
        },
    };
    let value: Value = serde_saphyr::from_str_with_options(text, options)
        .map_err(|_| anyhow!("invalid migration metadata YAML"))?;
    ensure!(
        value.is_object(),
        "expected a YAML mapping in the migration metadata"
    );
    Ok(value)
}

#[derive(Default)]
struct Input {
    root: BTreeMap<String, String>,
    files: BTreeMap<String, String>,
    seen: HashSet<String>,
    used: usize,
}

impl Input {
    fn add(&mut self, name: &str, read: impl FnOnce(usize) -> Result<Vec<u8>>) -> Result<()> {
        ensure!(
            self.seen.len() < COUNT && self.seen.insert(name.to_ascii_lowercase()),
            "duplicate or excessive entries in the migration archive"
        );
        let (dest, key, max) = if ROOT.contains(&name) {
            (&mut self.root, name, METADATA)
        } else {
            let file = name
                .strip_prefix("profiles/")
                .ok_or_else(|| anyhow!(INVALID))?;
            // The upstream writer includes unrelated files such as .DS_Store.
            ensure!(
                !file.is_empty()
                    && file.len() <= 255
                    && !matches!(file, "." | "..")
                    && !file.contains(['/', '\\', ':', '%'])
                    && !file.chars().any(char::is_control),
                INVALID
            );
            if ![".yaml", ".yml", ".js"]
                .iter()
                .any(|ext| file.ends_with(ext))
            {
                return Ok(());
            }
            ensure!(profile_name(file), "unsafe profile filename");
            (&mut self.files, file, PROFILE)
        };
        let limit = max.min(TOTAL - self.used);
        let data = read(limit)?;
        ensure!(data.len() <= limit, "migration size limit exceeded");
        self.used += data.len();
        dest.insert(
            key.to_owned(),
            String::from_utf8(data).map_err(|_| anyhow!("invalid migration text encoding"))?,
        );
        Ok(())
    }
    fn finish(mut self) -> Result<VergeData> {
        let parse = |name: &str| {
            metadata(
                self.root
                    .get(name)
                    .ok_or_else(|| anyhow!("missing migration metadata: {name}"))?,
            )
        };
        let profiles = parse("profiles.yaml")?;
        if let Some(items) = profiles.get("items").and_then(Value::as_array) {
            for name in items
                .iter()
                .filter_map(|item| item.get("file").and_then(Value::as_str))
            {
                ensure!(profile_name(name), "unsafe profile reference");
            }
        }
        let mut verge = parse("verge.yaml")?;
        if let Some(map) = verge.as_object_mut() {
            map.retain(|k, _| {
                !matches!(
                    k.as_str(),
                    "webdav_url" | "webdav_username" | "webdav_password"
                )
            });
        }
        let clash = parse("config.yaml")?;
        Ok(VergeData {
            profiles,
            verge,
            clash,
            dns: self.root.remove("dns_config.yaml"),
            files: self.files,
        })
    }
}

/// Read only a user-selected Verge data directory or its original stored ZIP32.
/// Does not discover installations, extract files or restore credentials.
pub fn read_verge(path: &Path) -> Result<VergeData> {
    let mut input = Input::default();
    if path.symlink_metadata()?.is_dir() {
        let mut has_profiles = false;
        local::visit_existing(path, |name| {
            if ROOT.contains(&name) {
                input.add(name, |limit| {
                    local::read_limit(&path.join(name), limit as u64)
                })?;
            }
            has_profiles |= name == "profiles";
            Ok(())
        })?;
        ensure!(
            ROOT[..3].iter().all(|name| input.root.contains_key(*name)),
            "missing migration metadata"
        );
        if has_profiles {
            let dir = path.join("profiles");
            local::visit_existing(&dir, |name| {
                if matches!(name, "." | "..") {
                    return Ok(());
                }
                input.add(&format!("profiles/{name}"), |limit| {
                    local::read_limit(&dir.join(name), limit as u64)
                })
            })?;
        }
    } else {
        ensure!(
            path.extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("zip")),
            "select a ZIP backup or data directory"
        );
        read_zip(&local::read(path)?, &mut input)?;
    }
    input.finish()
}

fn take<'a>(data: &mut &'a [u8], len: usize) -> Result<&'a [u8]> {
    let (head, tail) = data.split_at_checked(len).ok_or_else(|| anyhow!(INVALID))?;
    *data = tail;
    Ok(head)
}

// The original writer uses Stored and seekable output. Walk the directory in
// lockstep with the local records: no deflation, overlaps, hidden entries,
// duplicate names, encryption, ZIP64, alternate names or data descriptors.
fn read_zip(data: &[u8], input: &mut Input) -> Result<()> {
    let word = |s: &[u8], i: usize| u16::from_le_bytes([s[i], s[i + 1]]) as usize;
    let long =
        |s: &[u8], i: usize| u32::from_le_bytes([s[i], s[i + 1], s[i + 2], s[i + 3]]) as usize;
    ensure!(data.len() >= 22, INVALID);
    let (body, end) = data.split_at(data.len() - 22);
    let count = word(end, 10);
    ensure!(
        &end[..8] == b"PK\x05\x06\0\0\0\0"
            && count == word(end, 8)
            && count <= COUNT
            && word(end, 20) == 0,
        INVALID
    );
    let (mut files, mut directory) = body
        .split_at_checked(long(end, 16))
        .ok_or_else(|| anyhow!(INVALID))?;
    ensure!(directory.len() == long(end, 12), INVALID);
    let mut folder = false;
    for _ in 0..count {
        let dir = take(&mut directory, 46)?;
        ensure!(
            &dir[..4] == b"PK\x01\x02"
                && dir[30..36] == [0; 6]
                && long(dir, 42) == long(end, 16) - files.len()
                && word(dir, 8) & !0x800 == 0
                && word(dir, 10) == 0
                && long(dir, 20) == long(dir, 24)
                && word(dir, 28) <= 264,
            INVALID
        );
        let name = take(&mut directory, word(dir, 28))?;
        let header = take(&mut files, 30)?;
        ensure!(
            &header[..4] == b"PK\x03\x04"
                && header[4..30] == dir[6..32]
                && take(&mut files, name.len())? == name,
            INVALID
        );
        let name = std::str::from_utf8(name).map_err(|_| anyhow!(INVALID))?;
        let payload = take(&mut files, long(dir, 20))?;
        ensure!(crc32fast::hash(payload) as usize == long(dir, 16), INVALID);
        let mode = word(dir, 40) & 0o170000;
        if name == "profiles/" {
            ensure!(
                !folder && payload.is_empty() && matches!(mode, 0 | 0o040000),
                INVALID
            );
            folder = true;
        } else {
            ensure!(matches!(mode, 0 | 0o100000) && dir[38] & 0x18 == 0, INVALID);
            input.add(name, |limit| {
                ensure!(payload.len() <= limit, "migration size limit exceeded");
                Ok(payload.to_vec())
            })?;
        }
    }
    ensure!(directory.is_empty() && files.is_empty(), INVALID);
    Ok(())
}
