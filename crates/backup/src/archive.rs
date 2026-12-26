use anyhow::{Result, anyhow, ensure};
use std::{
    collections::HashSet,
    fs::{self, File, OpenOptions},
    io::{self, Cursor, Read, Write},
    path::Path,
};
use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

const MAX_STATE: usize = 64 * 1024 * 1024;
const NAME: &str = "state.json";

/// Stream `src` into a brand-new gzip file at `dst` (mode 0600 on Unix).
/// Never overwrites an existing destination and removes partial output on error.
pub fn gzip_file(src: &mut File, dst: &Path) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let out = options.open(dst)?;
    let write_result = (|| -> io::Result<()> {
        let mut encoder = flate2::write::GzEncoder::new(out, flate2::Compression::default());
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = src.read(&mut buf)?;
            if n == 0 {
                break;
            }
            encoder.write_all(&buf[..n])?;
        }
        let mut file = encoder.finish()?;
        file.flush()?;
        Ok(())
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(dst);
    }
    write_result
}

/// Decompress up to `len` prefix bytes from a gzip stream for header validation.
pub fn gunzip_prefix(reader: impl Read, len: usize) -> io::Result<Vec<u8>> {
    let mut decoder = flate2::read::MultiGzDecoder::new(reader);
    let mut out = Vec::with_capacity(len);
    decoder.by_ref().take(len as u64).read_to_end(&mut out)?;
    Ok(out)
}

/// Decompress a gzip stream up to `max` uncompressed bytes. Returns an error if
/// the uncompressed payload exceeds `max` or is corrupt.
pub fn gunzip_bounded(reader: impl Read, max: usize) -> io::Result<Vec<u8>> {
    let mut decoder = flate2::read::MultiGzDecoder::new(reader);
    let mut out = Vec::new();
    decoder
        .by_ref()
        .take(max as u64 + 1)
        .read_to_end(&mut out)?;
    if out.len() > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "compressed log exceeds size limit",
        ));
    }
    Ok(out)
}

/// Encode a bounded multi-file diagnostics bundle into a standard Deflate ZIP.
pub fn encode_bundle(entries: &[(String, Vec<u8>)]) -> Result<Vec<u8>> {
    ensure!(
        !entries.is_empty() && entries.len() <= 256,
        "invalid bundle"
    );
    let mut seen = HashSet::with_capacity(entries.len());
    let mut total = 0usize;
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    let opts = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .unix_permissions(0o600);
    for (name, data) in entries {
        ensure!(
            !name.is_empty()
                && name.len() <= 200
                && !name.starts_with('/')
                && !name.ends_with('/')
                && !name.contains('\\')
                && !name
                    .split('/')
                    .any(|seg| seg.is_empty() || seg == "." || seg == "..")
                && seen.insert(name.as_str()),
            "invalid bundle entry name"
        );
        total = total
            .checked_add(data.len())
            .filter(|&n| n <= MAX_STATE)
            .ok_or_else(|| anyhow!("bundle exceeds size limit"))?;
        zip.start_file(name, opts)?;
        zip.write_all(data)?;
    }
    Ok(zip.finish()?.into_inner())
}

pub(super) fn encode(state: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        !state.is_empty() && state.len() <= MAX_STATE,
        "invalid state length"
    );
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    zip.start_file(
        NAME,
        SimpleFileOptions::default()
            .compression_method(CompressionMethod::Deflated)
            // The filename carries the timestamp. Keep the ZIP reproducible
            // for pre-change retry detection even with zip's time feature.
            .last_modified_time(zip::DateTime::default())
            .unix_permissions(0o600),
    )?;
    zip.write_all(state)?;
    Ok(zip.finish()?.into_inner())
}

// JetClash ZIP32 has fixed-length headers. Check both names and all offsets
// before inflating. No arbitrary directory allocation, extra fields, comments,
// descriptors, hidden local records, duplicate names or trailing payloads.
pub(super) fn decode(data: &[u8]) -> Result<Vec<u8>> {
    const LOCAL: usize = 30 + NAME.len();
    const CENTRAL: usize = 46 + NAME.len();
    const END: usize = 22;
    const INVALID: &str = "invalid JetClash backup";
    ensure!(
        data.len() >= LOCAL + CENTRAL + END && data.len() as u64 <= super::MAX_ARCHIVE,
        INVALID
    );
    let (body, end) = data.split_at(data.len() - END);
    let (file, dir) = body.split_at(body.len() - CENTRAL);
    let (header, payload) = file.split_at(LOCAL);
    let word = |s: &[u8], i: usize| u16::from_le_bytes([s[i], s[i + 1]]);
    let long = |s: &[u8], i: usize| u32::from_le_bytes([s[i], s[i + 1], s[i + 2], s[i + 3]]);
    ensure!(
        &end[..12] == b"PK\x05\x06\0\0\0\0\x01\0\x01\0"
            && long(end, 12) as usize == CENTRAL
            && long(end, 16) as usize == file.len()
            && word(end, 20) == 0,
        INVALID
    );
    ensure!(
        &dir[..4] == b"PK\x01\x02"
            && &dir[46..] == NAME.as_bytes()
            && dir[30..36] == [0; 6]
            && long(dir, 42) == 0
            && matches!(word(dir, 40) & 0o170000, 0 | 0o100000)
            && dir[38] & 0x18 == 0,
        INVALID
    );
    ensure!(
        &header[..4] == b"PK\x03\x04"
            && &header[30..] == NAME.as_bytes()
            && header[4..30] == dir[6..32]
            && word(header, 26) as usize == NAME.len()
            && word(header, 6) & !0x806 == 0
            && long(header, 18) as usize == payload.len(),
        INVALID
    );
    let size = long(header, 22) as usize;
    ensure!((1..=MAX_STATE).contains(&size), INVALID);
    let state = match word(header, 8) {
        0 if payload.len() == size => payload.to_vec(),
        8 => {
            let mut inflater = flate2::Decompress::new(false);
            let mut out = vec![0; size + 1];
            let status = inflater
                .decompress(payload, &mut out, flate2::FlushDecompress::Finish)
                .map_err(|_| anyhow!(INVALID))?;
            ensure!(
                status == flate2::Status::StreamEnd
                    && inflater.total_in() == payload.len() as u64
                    && inflater.total_out() == size as u64,
                INVALID
            );
            out.truncate(size);
            out
        }
        _ => anyhow::bail!(INVALID),
    };
    ensure!(crc32fast::hash(&state) == long(header, 14), INVALID);
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Seek;

    #[test]
    fn gzip_and_bundle_round_trip_and_bounds() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let src_path = dir.path().join("sample.log");
        let dst_path = dir.path().join("sample.log.gz");
        let body = b"# JetClash log v1\n01:02:03 [Info] hello diagnostics\n".repeat(40);
        fs::write(&src_path, &body)?;
        let mut src = File::open(&src_path)?;
        gzip_file(&mut src, &dst_path)?;
        assert!(fs::metadata(&dst_path)?.len() < body.len() as u64);
        assert!(gzip_file(&mut src, &dst_path).is_err());

        let mut gz = File::open(&dst_path)?;
        assert_eq!(gunzip_prefix(&mut gz, 18)?, b"# JetClash log v1\n");
        gz.seek(io::SeekFrom::Start(0))?;
        assert_eq!(gunzip_bounded(&mut gz, body.len())?, body);
        gz.seek(io::SeekFrom::Start(0))?;
        assert!(gunzip_bounded(&mut gz, body.len() - 1).is_err());

        let bundle = encode_bundle(&[
            ("summary.txt".into(), b"ok".to_vec()),
            ("logs/jetclash-86400-1.log".into(), body.clone()),
        ])?;
        let mut reader = zip::ZipArchive::new(Cursor::new(bundle))?;
        assert_eq!(reader.len(), 2);
        let mut text = String::new();
        reader.by_name("summary.txt")?.read_to_string(&mut text)?;
        assert_eq!(text, "ok");
        let mut log = Vec::new();
        reader
            .by_name("logs/jetclash-86400-1.log")?
            .read_to_end(&mut log)?;
        assert_eq!(log, body);

        for bad in ["", "/abs", "../escape", "a\\b", "dir/"] {
            assert!(encode_bundle(&[(bad.into(), b"x".to_vec())]).is_err());
        }
        assert!(
            encode_bundle(&[
                ("a.txt".into(), b"1".to_vec()),
                ("a.txt".into(), b"2".to_vec())
            ])
            .is_err()
        );
        Ok(())
    }
}
