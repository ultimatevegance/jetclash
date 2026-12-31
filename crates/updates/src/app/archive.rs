use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, Cursor, Read, Write},
    path::{Path, PathBuf},
};

pub(super) const LIMIT: u64 = 512 << 20;
const FILE_LIMIT: u64 = 192 << 20;

#[derive(Clone, Copy)]
pub(super) enum Platform {
    MacArm,
    MacIntel,
    Windows,
    Linux,
}

impl Platform {
    pub(super) fn native() -> Option<Self> {
        match (std::env::consts::OS, std::env::consts::ARCH) {
            ("macos", "aarch64") => Some(Self::MacArm),
            ("macos", "x86_64") => Some(Self::MacIntel),
            ("windows", "x86_64") => Some(Self::Windows),
            ("linux", "x86_64") if cfg!(target_env = "gnu") => Some(Self::Linux),
            _ => None,
        }
    }

    fn root(self) -> &'static str {
        match self {
            Self::MacArm | Self::MacIntel => "JetClash.app/Contents",
            Self::Windows => "JetClash-windows-x86_64",
            Self::Linux => "JetClash-linux-x86_64",
        }
    }

    pub(super) fn name(self, tag: &str) -> String {
        let target = match self {
            Self::MacArm => "macos-arm64",
            Self::MacIntel => "macos-x86_64",
            Self::Windows => "windows-x86_64",
            Self::Linux => "linux-x86_64",
        };
        format!("JetClash-{tag}-{target}.zip")
    }

    // Match candidate_files and the native pathlib ordering in package-jetclash.py.
    pub(super) fn layout(self) -> Vec<(String, bool)> {
        let mac = matches!(self, Self::MacArm | Self::MacIntel);
        let root = self.root();
        let resources = if mac { "Resources/" } else { "" };
        let mut files: Vec<_> = [
            "LICENSE",
            "JetClash-NOTICES.md",
            "assets/phosphor/LICENSE",
            "engines/Country.mmdb",
            "engines/geoip.dat",
            "engines/geosite.dat",
            "engines/MIHOMO-LICENSE",
            "engines/META-RULES-DAT-LICENSE",
        ]
        .map(|name| (format!("{root}/{resources}{name}"), false))
        .into();
        let extra: &[(&str, bool)] = match self {
            Self::MacArm | Self::MacIntel => &[
                ("Info.plist", false),
                ("_CodeSignature/CodeResources", false),
                ("Resources/JetClash.icns", false),
                ("MacOS/jetclash", true),
                ("MacOS/jetclash-service", true),
                ("MacOS/mihomo", true),
            ],
            Self::Windows => &[
                ("JetClash.svg", false),
                ("jetclash.exe", true),
                ("jetclash-service.exe", true),
                ("engines/mihomo.exe", true),
            ],
            Self::Linux => &[
                ("JetClash.svg", false),
                ("jetclash", true),
                ("engines/mihomo", true),
            ],
        };
        files.extend(
            extra
                .iter()
                .map(|&(name, program)| (format!("{root}/{name}"), program)),
        );
        if matches!(self, Self::Windows) {
            files.sort_by_key(|(name, _)| name.to_ascii_lowercase());
        } else {
            files.sort();
        }
        files
    }
}

fn require(ok: bool) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::ErrorKind::InvalidData.into())
    }
}

// Accept just the packager's single-disk ZIP32 subset. Check the count before
// allocating a ZIP index and reject gaps, extra fields, comments, descriptors,
// inconsistent local records and aliases before opening any output file.
fn headers(raw: &[u8], platform: Platform, files: &[(String, bool)]) -> io::Result<()> {
    let invalid = io::ErrorKind::InvalidData;
    let end = raw.len().checked_sub(22).ok_or(invalid)?;
    let footer = &raw[end..];
    let count = (files.len() as u16).to_le_bytes();
    require(
        &footer[..8] == b"PK\x05\x06\0\0\0\0"
            && footer[8..10] == count
            && footer[10..12] == count
            && footer[20..] == [0; 2],
    )?;
    let number =
        |bytes: &[u8]| u32::from_le_bytes(bytes.try_into().expect("four-byte ZIP field")) as usize;
    let start = number(&footer[16..20]);
    require(start.checked_add(number(&footer[12..16])) == Some(end))?;
    let mut central = &raw[start..end];
    let mut local = &raw[..start];
    let mut total = 0;
    for (name, program) in files {
        let (c, rest) = central.split_at_checked(46 + name.len()).ok_or(invalid)?;
        central = rest;
        let (l, data) = local.split_at_checked(30 + name.len()).ok_or(invalid)?;
        let mode = u16::from_le_bytes([c[40], c[41]]);
        let executable = *program && (!matches!(platform, Platform::Windows) || mode != 0o100644);
        let size = number(&c[24..28]) as u64;
        total += size;
        require(
            &c[..4] == b"PK\x01\x02"
                && c[5] == 3
                && c[8..12] == [0, 0, 8, 0]
                && c[28..30] == (name.len() as u16).to_le_bytes()
                && c[30..36] == [0; 6]
                && mode == if executable { 0o100755 } else { 0o100644 }
                && number(&c[42..46]) == start - local.len()
                && &c[46..] == name.as_bytes()
                && &l[..4] == b"PK\x03\x04"
                && l[4..30] == c[6..32]
                && &l[30..] == name.as_bytes()
                && (1..=FILE_LIMIT).contains(&size)
                && total <= LIMIT,
        )?;
        local = data.get(number(&c[20..24])..).ok_or(invalid)?;
    }
    require(local.is_empty() && central.is_empty())
}

pub(super) fn unpack(raw: &[u8], platform: Platform, dest: Option<&Path>) -> io::Result<()> {
    unpack_members(raw, platform, dest).map(drop)
}

impl super::VerifiedUpdate {
    /// Extract into an empty private directory and return the SHA-256 of each
    /// authenticated ZIP member, keyed by its full package-relative archive path.
    pub fn extract_with_hashes(&self, dest: &Path) -> io::Result<BTreeMap<PathBuf, String>> {
        let platform = Platform::native().ok_or(io::ErrorKind::Unsupported)?;
        unpack_members(self.archive(), platform, Some(dest))
    }
}

fn unpack_members(
    raw: &[u8],
    platform: Platform,
    dest: Option<&Path>,
) -> io::Result<BTreeMap<PathBuf, String>> {
    require(raw.len() as u64 <= LIMIT)?;
    let files = platform.layout();
    headers(raw, platform, &files)?;
    let mut zip = zip::ZipArchive::new(Cursor::new(raw))?;
    require(zip.len() == files.len() && !zip.has_duplicate_names() && zip.offset() == 0)?;
    if let Some(dir) = dest {
        // A trailing slash or "/." otherwise makes lstat follow a directory link.
        let clean: std::path::PathBuf = dir.components().collect();
        let metadata = clean.symlink_metadata()?;
        require(metadata.is_dir())?;
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            require(metadata.file_attributes() & 0x400 == 0)?; // FILE_ATTRIBUTE_REPARSE_POINT
        }
        require(dir.read_dir()?.next().is_none())?;
    }
    let mut hashes = BTreeMap::new();
    for (i, (name, program)) in files.iter().enumerate() {
        let entry = zip.by_index(i)?;
        let size = entry.size();
        require(entry.name_raw() == name.as_bytes() && (1..=FILE_LIMIT).contains(&size))?;
        // Read through EOF for CRC validation, bounding actual inflation too.
        let mut reader = entry.take(size + 1);
        if let Some(dir) = dest {
            let path = dir.join(name);
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
            builder
                .recursive(true)
                .create(path.parent().ok_or(io::ErrorKind::InvalidInput)?)?;
            let mut output = File::create_new(path)?;
            // Never derive the expected digest by reopening the output path.
            let mut hash = Sha256::new();
            let mut buffer = [0; 32 * 1024];
            let mut written = 0;
            loop {
                let n = reader.read(&mut buffer)?;
                if n == 0 {
                    break;
                }
                written += n as u64;
                require(written <= size)?;
                hash.update(&buffer[..n]);
                output.write_all(&buffer[..n])?;
            }
            require(written == size)?;
            hashes.insert(PathBuf::from(name), format!("{:x}", hash.finalize()));
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                output.set_permissions(fs::Permissions::from_mode(if *program {
                    0o755
                } else {
                    0o644
                }))?;
            }
            #[cfg(not(unix))]
            let _ = program;
        } else {
            require(io::copy(&mut reader, &mut io::sink())? == size)?;
        }
    }
    Ok(hashes)
}

#[cfg(test)]
pub(super) fn package_options(program: bool) -> zip::write::SimpleFileOptions {
    // package-jetclash.py sets create_system = 3 even on Windows, where zip defaults to DOS.
    zip::write::SimpleFileOptions::default()
        .system(zip::System::Unix)
        .compression_method(zip::CompressionMethod::Deflated)
        .unix_permissions(if program { 0o755 } else { 0o644 })
}

#[test]
fn extracted_hashes_follow_the_zip_members_even_if_outputs_change() -> io::Result<()> {
    let platform = Platform::Linux;
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let mut expected = BTreeMap::new();
    for (name, program) in platform.layout() {
        writer.start_file(name.as_str(), package_options(program))?;
        let bytes = name.repeat(2048);
        writer.write_all(bytes.as_bytes())?;
        expected.insert(PathBuf::from(name), crate::digest(bytes.as_bytes()));
    }
    let raw = writer.finish()?.into_inner();
    let dir = tempfile::tempdir()?;
    let hashes = unpack_members(&raw, platform, Some(dir.path()))?;
    let exe = Path::new(platform.root()).join("jetclash");
    let path = dir.path().join(&exe);
    assert_eq!(hashes[&exe], crate::digest(&fs::read(&path)?));
    fs::write(&path, b"changed")?;
    assert_ne!(hashes[&exe], crate::digest(&fs::read(path)?));
    assert_eq!(hashes, expected);
    Ok(())
}
