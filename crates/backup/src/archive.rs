use anyhow::{Result, anyhow, ensure};
use std::io::{Cursor, Write};
use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

const MAX_STATE: usize = 64 * 1024 * 1024;
const NAME: &str = "state.json";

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
