use crate::data::{Preferences, now};
use regex::Regex;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    sync::{
        LazyLock,
        mpsc::{Receiver, SyncSender, sync_channel},
    },
    thread,
};

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Debug,
    Info,
    Warning,
    Error,
}

impl Level {
    pub fn allows(self, level: Self) -> bool {
        level >= self
    }

    pub fn key(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }
}

#[derive(Clone)]
pub struct Record {
    pub time: u64,
    pub level: Level,
    pub message: String,
}

static ANSI: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\x1b\[[0-9;]*[A-Za-z]").expect("static ANSI regex"));
static LINK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b[a-z][a-z0-9+.-]*://[^"'\s<>]+"#).expect("static URI regex")
});
static PRIVATE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(authorization|bearer|token|api[_-]?key|password|secret|uuid|private[-_]?key|passwd|psk|cookie)\b["']?\s*[:=\s]"#).expect("static credential regex")
});

const REDACTED: &str = msgid!("Credential fields redacted");
static PEM: LazyLock<Regex> = LazyLock::new(|| {
    // Accept clipped delimiters, including a partial PRIVATE label.
    Regex::new(concat!(
        r"(?im)-{2,}(BEGIN|END)(?:[ \t]+(?:[a-z0-9-]+[ \t]+){0,3}PRIV",
        r#"|(?:[ \t]+(?:RSA|EC|DSA|OPENSSH|ENCRYPTED))?(?:[ \t]+PRI?)?[- \t"'\r]*$)"#,
    ))
    .expect("PEM boundary")
});

fn clean(line: &str) -> String {
    let text = ANSI.replace_all(line, "");
    text.chars()
        .filter(|c| !c.is_control() || c.is_whitespace())
        .collect()
}

pub fn scrub(line: &str) -> String {
    let text = clean(line);
    if PEM.is_match(&text) {
        return REDACTED.to_owned();
    }
    scrub_fields(&text)
}

fn scrub_fields(text: &str) -> String {
    let text = LINK.replace_all(text, "[URL]");
    if PRIVATE.is_match(&text) {
        return REDACTED.to_owned();
    }
    text.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(1024)
        .collect()
}

impl Record {
    pub fn new(level: Level, message: &str) -> Self {
        Self {
            time: now(),
            level,
            message: scrub(message),
        }
    }
    fn from_scrubbed(message: String) -> Self {
        let lower = message.to_ascii_lowercase();
        let level = if ["error", "fatal", "panic"]
            .iter()
            .any(|s| lower.contains(s))
        {
            Level::Error
        } else if lower.contains("warn") {
            Level::Warning
        } else if lower.contains("debug") || lower.contains("trace") {
            Level::Debug
        } else {
            Level::Info
        };
        Self {
            message,
            level,
            time: now(),
        }
    }
    pub fn formatted(&self) -> String {
        self.format_message(&self.message)
    }

    fn format_message(&self, message: &str) -> String {
        format!(
            "{} [{:?}] {}",
            timestamp(self.time, "%H:%M:%S"),
            self.level,
            message
        )
    }
}

pub fn timestamp(seconds: u64, format: &str) -> String {
    i64::try_from(seconds)
        .ok()
        .and_then(|s| jiff::Timestamp::from_second(s).ok())
        .map(|t| {
            t.to_zoned(jiff::tz::TimeZone::system())
                .strftime(format)
                .to_string()
        })
        .unwrap_or_else(|| "—".into())
}

// A missing footer must not silence the pipe. Recognize continuation lines
// after stripping common logrus, timestamp and bracketed level prefixes.
fn pem_continuation(line: &str) -> bool {
    static BODY: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"(?i)^(?:(?:erro|info|debu|warn|fata)?\[[^\]]*\]\s*",
            r"|[0-9][0-9:T.Z+-]*\s+|(?:info|debug|warn|error|fatal):?\s+)*",
            r#"[\s"']*(?:[a-z0-9+/_=-]+|(?:Proc-Type|DEK-Info):.*|-----END .*)?["']?$"#,
        ))
        .expect("PEM continuation")
    });
    let payload = line.rsplit_once("msg=").map_or(line, |(_, msg)| {
        msg.strip_prefix('"')
            .and_then(|s| s.split_once('"'))
            .map_or(msg, |(quoted, _)| quoted)
    });
    BODY.is_match(payload.trim())
}

/// Never block the core's stdout on a busy window or retain unbounded lines.
fn pump(reader: impl Read + Send + 'static, sender: SyncSender<Record>) {
    thread::spawn(move || {
        let mut stream = BufReader::new(reader);
        const LIMIT: usize = 8192;
        const OVERLAP: usize = 128;
        let mut bytes = Vec::with_capacity(LIMIT + OVERLAP);
        let mut in_key = false;
        loop {
            let oversized = !bytes.is_empty();
            let read = match stream
                .by_ref()
                .take(LIMIT as u64)
                .read_until(b'\n', &mut bytes)
            {
                Err(_) | Ok(0) => break,
                Ok(n) => n,
            };
            let line = clean(&String::from_utf8_lossy(&bytes));
            let boundary = PEM.captures_iter(&line).last();
            if let Some(marker) = &boundary {
                in_key = marker[1].eq_ignore_ascii_case("begin");
            }
            if read == LIMIT && !bytes.ends_with(b"\n") {
                // Discard the long line, but scan even delimiters split across reads.
                bytes.drain(..bytes.len() - OVERLAP);
                continue;
            }
            bytes.clear();
            if oversized {
                continue;
            }
            let message = if boundary.is_some() {
                REDACTED.to_owned()
            } else if in_key && pem_continuation(&line) {
                continue;
            } else {
                in_key = false;
                scrub_fields(&line)
            };
            let record = Record::from_scrubbed(message);
            if !record.message.is_empty() {
                let _ = sender.try_send(record);
            }
        }
    });
}

pub fn pipes(child: &mut std::process::Child) -> Receiver<Record> {
    let (tx, rx) = sync_channel(1024);
    if let Some(stdout) = child.stdout.take() {
        pump(stdout, tx.clone());
    }
    if let Some(stderr) = child.stderr.take() {
        pump(stderr, tx);
    }
    rx
}

pub struct Journal {
    dir: PathBuf,
    active: Option<(Limits, PathBuf)>,
}

const DAY: u64 = 86400;
const HEADER: &[u8] = b"# JetClash journal v1\n";

#[derive(Clone, Copy, PartialEq, Eq)]
struct Limits {
    day: u64,
    days: u32,
    files: usize,
    bytes: u64,
}

fn unsafe_log() -> io::Error {
    io::Error::other(msgid!("Unsafe log path"))
}

fn plain(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return false; // Includes junctions.
        }
    }
    !meta.is_symlink()
}

#[cfg(windows)]
fn single_link(file: &File) -> bool {
    use std::os::windows::io::AsRawHandle;
    // FILE_STANDARD_INFO exposes the link count on stable Rust.
    #[repr(C)]
    #[derive(Default)]
    struct StandardInfo {
        allocation: i64,
        size: i64,
        links: u32,
        delete_pending: u8,
        directory: u8,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetFileInformationByHandleEx(
            handle: *mut std::ffi::c_void,
            class: i32,
            info: *mut StandardInfo,
            size: u32,
        ) -> i32;
    }
    let mut info = StandardInfo::default();
    // SAFETY: file remains open and the buffer matches FileStandardInfo (1).
    let ok = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            1,
            &mut info,
            size_of::<StandardInfo>() as u32,
        )
    };
    ok != 0 && info.links == 1
}

fn check_dir(dir: &Path) -> io::Result<()> {
    let root = dir.parent().ok_or_else(unsafe_log)?.symlink_metadata()?;
    if !plain(&root) || !root.is_dir() {
        return Err(unsafe_log());
    }
    #[cfg(unix)]
    let created = {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(dir)
    };
    #[cfg(not(unix))]
    let created = fs::create_dir(dir);
    if let Err(e) = created
        && e.kind() != io::ErrorKind::AlreadyExists
    {
        return Err(e);
    }
    let meta = dir.symlink_metadata()?;
    if !plain(&meta) || !meta.is_dir() {
        return Err(unsafe_log());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid has no preconditions.
        if meta.mode() & 0o077 != 0 || meta.uid() != unsafe { libc::geteuid() } {
            return Err(unsafe_log());
        }
    }
    Ok(())
}

// Legacy daily files have no marker. Never append to them; accept for expiry
// only if the entire bounded file matches the old formatter.
fn legacy_log(file: File, len: u64) -> bool {
    static ROW: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9] \[(Info|Debug|Warning|Error)\] ")
            .expect("legacy log row")
    });
    if len == 0 || len > 12 * 1024 * 1024 {
        return false;
    }
    let mut input = BufReader::new(file.take(len));
    let mut line = String::new();
    loop {
        line.clear();
        match input.by_ref().take(4200).read_line(&mut line) {
            Ok(0) => return input.into_inner().limit() == 0,
            Ok(_)
                if line.strip_suffix('\n').is_some_and(|s| {
                    ROW.find(s).is_some_and(|prefix| {
                        let message = &s[prefix.end()..];
                        message.chars().count() <= 1024 && !message.contains(char::is_control)
                    })
                }) => {}
            _ => return false,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FileKind {
    Plain,
    Gzip,
    Legacy,
}

fn owned_file(path: &Path, kind: FileKind, append: bool) -> io::Result<Option<File>> {
    let meta = path.symlink_metadata()?;
    if !plain(&meta) || !meta.is_file() {
        return Ok(None);
    }
    let mut options = OpenOptions::new();
    options.read(true).append(append);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        // SAFETY: geteuid has no preconditions.
        if meta.nlink() != 1 || meta.uid() != unsafe { libc::geteuid() } {
            return Ok(None);
        }
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x00200000); // FILE_FLAG_OPEN_REPARSE_POINT
    }
    let mut file = options.open(path)?;
    let opened = file.metadata()?;
    if !plain(&opened) || !opened.is_file() {
        return Ok(None);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if opened.nlink() != 1
            || opened.dev() != meta.dev()
            || opened.ino() != meta.ino()
            || (kind != FileKind::Legacy && opened.mode() & 0o077 != 0)
        {
            return Ok(None);
        }
    }
    #[cfg(windows)]
    if !single_link(&file) {
        return Ok(None);
    }
    let valid = match kind {
        FileKind::Legacy => legacy_log(file.try_clone()?, opened.len()),
        FileKind::Plain => {
            let mut header = [0; HEADER.len()];
            opened.len() >= HEADER.len() as u64 && {
                file.read_exact(&mut header)?;
                header == HEADER
            }
        }
        FileKind::Gzip => {
            opened.len() >= 18
                && jetclash_backup::gunzip_prefix(file.try_clone()?, HEADER.len())
                    .is_ok_and(|prefix| prefix == HEADER)
        }
    };
    Ok(valid.then_some(file))
}

fn log_name(name: &str) -> Option<(u64, u64, bool)> {
    let (stem, compressed) = if let Some(stem) = name.strip_suffix(".log.gz") {
        (stem, true)
    } else {
        (name.strip_suffix(".log")?, false)
    };
    let (day, seq) = if let Some(rest) = stem.strip_prefix("jetclash-") {
        let (day, seq) = rest.split_once('-')?;
        let seq = seq.parse::<u64>().ok()?;
        if seq == 0 || rest != format!("{day}-{seq}") {
            return None;
        }
        (day, seq)
    } else if !compressed {
        (stem, 0)
    } else {
        return None;
    };
    let stamp = day.parse::<u64>().ok()?;
    (stamp.is_multiple_of(DAY) && day == stamp.to_string()).then_some((stamp, seq, compressed))
}

fn file_kind(seq: u64, compressed: bool) -> FileKind {
    if seq == 0 {
        FileKind::Legacy
    } else if compressed {
        FileKind::Gzip
    } else {
        FileKind::Plain
    }
}

/// Compress a closed, verified JetClash `.log` file into `.log.gz` and remove
/// the plain file only after the compressed archive is safely written.
fn archive_log(path: &Path) -> io::Result<Option<PathBuf>> {
    use std::io::Seek;
    let Some(mut src) = owned_file(path, FileKind::Plain, false)? else {
        return Ok(None);
    };
    let mut name = path.file_name().ok_or_else(unsafe_log)?.to_os_string();
    name.push(".gz");
    let dst = path.with_file_name(name);
    if dst.symlink_metadata().is_ok() {
        return Ok(None);
    }
    src.seek(io::SeekFrom::Start(0))?;
    jetclash_backup::gzip_file(&mut src, &dst)?;
    drop(src);
    if owned_file(path, FileKind::Plain, false)?.is_some() {
        let _ = fs::remove_file(path);
    }
    Ok(Some(dst))
}

/// Collect recent verified JetClash logs (plain `.log` and decompressed
/// `.log.gz`) newest-first within `max_total_bytes`, then return them in
/// chronological order as `(archive_entry_name, bytes)` pairs.
pub fn collect_recent_logs(root: &Path, max_total_bytes: usize) -> Vec<(String, Vec<u8>)> {
    use std::io::Seek;
    const PER_FILE_LIMIT: usize = 8 * 1024 * 1024;
    let dir = root.join("logs");
    if check_dir(&dir).is_err() || max_total_bytes == 0 {
        return Vec::new();
    }
    let Ok(entries) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut logs = Vec::new();
    for entry in entries.flatten() {
        let Some((day, seq, compressed)) = entry.file_name().to_str().and_then(log_name) else {
            continue;
        };
        if seq == 0 {
            continue;
        }
        let path = entry.path();
        let kind = file_kind(seq, compressed);
        if let Ok(Some(_)) = owned_file(&path, kind, false) {
            logs.push((day, seq, compressed, path));
        }
    }
    // Newest first so tight budgets always keep the most recent troubleshooting context.
    // Prefer plain `.log` over `.log.gz` if the same `(day, seq)` ever appears twice.
    logs.sort_unstable_by_key(|a| std::cmp::Reverse((a.0, a.1, !a.2)));
    let mut remaining = max_total_bytes;
    let mut seen = std::collections::HashSet::new();
    let mut collected = Vec::new();
    for (day, seq, compressed, path) in logs {
        if remaining == 0 {
            break;
        }
        if !seen.insert((day, seq)) {
            continue;
        }
        let kind = file_kind(seq, compressed);
        let Ok(Some(mut file)) = owned_file(&path, kind, false) else {
            continue;
        };
        if file.seek(io::SeekFrom::Start(0)).is_err() {
            continue;
        }
        let budget = remaining.min(PER_FILE_LIMIT);
        let data = if compressed {
            match jetclash_backup::gunzip_bounded(file, budget) {
                Ok(bytes) => bytes,
                Err(_) => continue,
            }
        } else {
            let mut buf = Vec::new();
            if file.take(budget as u64).read_to_end(&mut buf).is_err() {
                continue;
            }
            buf
        };
        if data.is_empty() {
            continue;
        }
        remaining = remaining.saturating_sub(data.len());
        collected.push((day, seq, format!("logs/jetclash-{day}-{seq}.log"), data));
    }
    collected.sort_unstable_by_key(|a| (a.0, a.1));
    collected
        .into_iter()
        .map(|(_, _, name, data)| (name, data))
        .collect()
}

impl Journal {
    pub fn new(root: &Path) -> Self {
        Self {
            dir: root.join("logs"),
            active: None,
        }
    }
    pub fn write(&mut self, records: &[Record], prefs: &Preferences) -> io::Result<()> {
        self.write_batch(
            records,
            Limits {
                day: now() / DAY * DAY,
                days: prefs.log_retention,
                files: prefs.log_max_files as usize,
                bytes: u64::from(prefs.log_max_mib) * 1024 * 1024,
            },
        )
    }

    fn write_batch(&mut self, records: &[Record], limits: Limits) -> io::Result<()> {
        if limits.days == 0 || records.is_empty() {
            return Ok(());
        }
        check_dir(&self.dir)?;
        let mut current = None;
        if let Some((previous, path)) = self.active.take()
            && previous == limits
            && let Ok(Some(file)) = owned_file(&path, FileKind::Plain, true)
        {
            current = Some((path, file));
        }
        let mut size = 0;
        if let Some((_, file)) = &current {
            size = file.metadata()?.len();
        }
        for row in records {
            let mut line = row.format_message(&scrub(&row.message));
            line.push('\n');
            let len = line.len() as u64;
            if current.is_none() || size.saturating_add(len) > limits.bytes {
                drop(current.take());
                let (path, file) = self.rotate(limits, len)?;
                size = file.metadata()?.len();
                current = Some((path, file));
            }
            if let Some((_, file)) = &mut current {
                file.write_all(line.as_bytes())?;
                size += len;
            }
        }
        self.active = current.map(|(path, _)| (limits, path));
        Ok(())
    }

    fn rotate(&self, limits: Limits, len: u64) -> io::Result<(PathBuf, File)> {
        let cutoff = limits.day.saturating_sub(u64::from(limits.days - 1) * DAY);
        let mut logs = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let Some((day, seq, compressed)) = entry.file_name().to_str().and_then(log_name) else {
                continue;
            };
            let path = entry.path();
            if day <= limits.day
                && let Ok(Some(_)) = owned_file(&path, file_kind(seq, compressed), false)
            {
                logs.push((day, seq, compressed, path));
            }
        }
        logs.sort_unstable();
        let mut next = 1;
        let mut output = None;
        if let Some((day, seq, compressed, path)) = logs.last()
            && *day == limits.day
            && *seq != 0
        {
            next = seq.checked_add(1).ok_or_else(unsafe_log)?;
            if !*compressed
                && let Some(file) = owned_file(path, FileKind::Plain, true)?
                && file.metadata()?.len().saturating_add(len) <= limits.bytes
            {
                output = Some((path.clone(), file));
            }
        }
        if output.is_none() {
            if limits.files == 0 || HEADER.len() as u64 + len > limits.bytes {
                return Err(unsafe_log());
            }
            let mut options = OpenOptions::new();
            options.create_new(true).append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            loop {
                let path = self.dir.join(format!("jetclash-{}-{next}.log", limits.day));
                let gz_path = self
                    .dir
                    .join(format!("jetclash-{}-{next}.log.gz", limits.day));
                if gz_path.symlink_metadata().is_ok() {
                    next = next.checked_add(1).ok_or_else(unsafe_log)?;
                    continue;
                }
                match options.open(&path) {
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                        next = next.checked_add(1).ok_or_else(unsafe_log)?;
                    }
                    Err(e) => return Err(e),
                    Ok(mut file) => {
                        file.write_all(HEADER)?;
                        output = Some((path.clone(), file));
                        logs.push((limits.day, next, false, path));
                        break;
                    }
                }
            }
        }
        let active_path = output.as_ref().map(|(p, _)| p.clone());
        let excess = logs.len().saturating_sub(limits.files);
        for (index, (day, seq, compressed, path)) in logs.into_iter().enumerate() {
            if index < excess || day < cutoff {
                if owned_file(&path, file_kind(seq, compressed), false)?.is_some() {
                    fs::remove_file(path)?;
                }
                continue;
            }
            // Compress retained historical plain logs (any verified non-active `.log`).
            if seq != 0 && !compressed && active_path.as_deref() != Some(path.as_path()) {
                let _ = archive_log(&path);
            }
        }
        output.ok_or_else(unsafe_log)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pumped(input: &str) -> Vec<String> {
        let (tx, rx) = sync_channel(1024);
        pump(io::Cursor::new(input.as_bytes().to_vec()), tx);
        rx.into_iter().map(|row| row.message).collect()
    }

    #[test]
    fn pem_pipe_blocks_and_prefixes() {
        for prefix in ["", "[ERROR] ", "time=\"12:00\" level=error msg="] {
            let rows = pumped(&format!(
                "before\n{prefix}\"-----BEGIN RSA PRIVATE KEY-----\"\r\n\
                 {prefix}Proc-Type: 4,ENCRYPTED\n{prefix}DEK-Info: AES,Canary\n\n\
                 {prefix}\"CanaryOne+/==\"\n{prefix}CanaryTwo\n\
                 {prefix}-----END RSA PRIVATE KEY-----\nafter\n"
            ));
            assert_eq!(rows.first().unwrap(), "before");
            assert_eq!(rows.last().unwrap(), "after");
            assert!(rows.iter().all(|s| !s.contains("Canary")));
        }
    }

    #[test]
    fn pem_pipe_recovers_from_broken_boundaries() {
        for end in ["-----END EC PRIVATE KEY-----\n", "-----END PRIV\n", ""] {
            let rows = pumped(&format!(
                "-----END PRIVATE KEY-----\nnormal log\n-----BEGIN PRIVATE KE\n\
                 CanaryOne\n-----BEGIN OPENSSH PRIVATE KEY-----\nCanaryTwo\n\
                 {end}level=info msg=\"listener started\"\nnormal log\n"
            ));
            assert!(rows.iter().all(|s| !s.contains("Canary")));
            assert_eq!(rows.iter().filter(|s| *s == "normal log").count(), 2);
            assert!(rows.iter().any(|s| s.contains("listener started")));
        }
        assert!(
            pumped("-----BEGIN PRIVATE KEY-----\nCanaryEOF")
                .iter()
                .all(|s| !s.contains("Canary"))
        );
    }

    #[test]
    fn pem_pipe_oversized_lines() {
        let big = "X".repeat(32760);
        let rows = pumped(&format!(
            "{big}-----BEGIN PRIVATE KEY-----\nCanaryStart\n{big}\nCanaryEnd\n\
             {big}-----END PRIVATE KEY-----\nafter\n"
        ));
        assert!(rows.iter().all(|s| !s.contains("Canary")));
        assert_eq!(rows.last().unwrap(), "after");
    }

    #[test]
    fn pem_embedded_error() {
        for error in [
            "failed: -----BEGIN EC PRIVATE KEY-----\nCanary\n-----END EC PRIVATE KEY-----",
            "parse: -----BEGIN ENCRYPTED PRIVATE KEY-----\\nCanary",
            "failed: -----BEGIN PRI\x1b[31mVATE KEY----- Canary",
            "Canary -----END PRIVATE KEY-----",
        ] {
            assert!(!Record::new(Level::Error, error).message.contains("Canary"));
        }
    }

    #[test]
    fn pem_clipped_markers_and_logrus_fields() {
        let rows = pumped(
            "-----BEGIN RSA\nERRO[0001] CanaryOne\n\
             level=error msg=\"CanaryTwo\" component=tls\n-----END\nready\n\
             -----BEGIN PRIVATE KEY-----CanaryThree-----END PRIVATE KEY-----\n\
             -----BEGIN CERTIFICATE-----\npublic\n-----END CERTIFICATE-----\n",
        );
        assert!(rows.iter().all(|s| !s.contains("Canary")));
        assert!(rows.iter().any(|s| s == "ready"));
        assert!(rows.iter().any(|s| s == "public"));
    }

    #[test]
    fn pem_unrelated_footer_does_not_expose_remaining_body() {
        let rows = pumped(
            "-----BEGIN EC PRIVATE KEY-----\nCanaryOne\n-----END CERTIFICATE-----\n\
             CanaryTwo\n-----END EC PRIVATE KEY-----\nready\n",
        );
        assert!(rows.iter().all(|s| !s.contains("Canary")));
        assert_eq!(rows.last().unwrap(), "ready");
    }

    fn limits() -> Limits {
        Limits {
            day: 10 * DAY,
            days: 2,
            files: 4,
            bytes: 1024,
        }
    }

    #[test]
    fn log_limits_and_levels_round_trip() {
        let mut p: Preferences = serde_json::from_str("{}").unwrap();
        assert_eq!(
            (p.log_max_mib, p.log_max_files, p.log_app_level),
            (8, 14, Level::Debug)
        );
        let levels = [Level::Debug, Level::Info, Level::Warning, Level::Error];
        for (i, level) in levels.into_iter().enumerate() {
            p.log_app_level = level;
            assert_eq!(
                serde_json::to_value(&p).unwrap()["log_app_level"],
                level.key()
            );
            for (j, row) in levels.into_iter().enumerate() {
                assert_eq!(level.allows(row), j >= i);
            }
        }
        assert!(serde_json::from_str::<Preferences>(r#"{"log_app_level":"unknown"}"#).is_err());
        for (days, size, files) in [(366, 1, 1), (1, 0, 1), (1, 65, 1), (1, 1, 0), (1, 1, 101)] {
            p.log_retention = days;
            p.log_max_mib = size;
            p.log_max_files = files;
            assert!(p.validate().is_err());
        }
    }

    #[test]
    fn log_batch_rotates_at_byte_boundary_and_reopens() -> io::Result<()> {
        let root = tempfile::tempdir()?;
        let mut journal = Journal::new(root.path());
        let rows: Vec<_> = (0..7)
            .map(|i| Record::new(Level::Info, &format!("测试 {i}")))
            .collect();
        let mut policy = limits();
        policy.bytes = (HEADER.len() + 2 * (rows[0].formatted().len() + 1)) as u64;
        journal.write_batch(&rows[..5], policy)?;
        let path = |i| {
            root.path()
                .join(format!("logs/jetclash-{}-{i}.log", policy.day))
        };
        let gz = |i| {
            root.path()
                .join(format!("logs/jetclash-{}-{i}.log.gz", policy.day))
        };
        for i in 1..=2 {
            assert!(!path(i).exists() && gz(i).exists());
            let raw = jetclash_backup::gunzip_bounded(File::open(gz(i))?, 4096)?;
            assert_eq!(raw.len() as u64, policy.bytes);
        }
        assert!(fs::read_to_string(path(3))?.contains("测试 4"));
        let mut reopened = Journal::new(root.path());
        reopened.write_batch(&rows[5..6], policy)?;
        assert_eq!(fs::metadata(path(3))?.len(), policy.bytes);
        policy.files = 2;
        reopened.write_batch(&rows[6..], policy)?;
        assert!(!path(1).exists() && !gz(1).exists() && !path(2).exists() && !gz(2).exists());
        assert!(!path(3).exists() && gz(3).exists());
        let raw3 =
            String::from_utf8(jetclash_backup::gunzip_bounded(File::open(gz(3))?, 4096)?).unwrap();
        assert!(raw3.contains("测试 5"));
        assert!(fs::read_to_string(path(4))?.contains("测试 6"));
        let recent = collect_recent_logs(root.path(), 16 * 1024);
        assert_eq!(recent.len(), 2);
        assert!(recent[0].0.ends_with("-3.log") && recent[1].0.ends_with("-4.log"));
        assert!(String::from_utf8_lossy(&recent[0].1).contains("测试 5"));
        assert!(String::from_utf8_lossy(&recent[1].1).contains("测试 6"));
        policy.files = 1;
        reopened.write_batch(&rows, policy)?;
        assert_eq!(fs::read_dir(&reopened.dir)?.count(), 1);
        assert!(fs::read_to_string(path(7))?.contains("测试 6"));
        Ok(())
    }

    #[test]
    fn log_disabled_expiry_legacy_and_privacy() -> io::Result<()> {
        let root = tempfile::tempdir()?;
        let mut journal = Journal::new(root.path());
        let mut policy = limits();
        let mut row = Record::new(Level::Info, "example");
        row.message = "cookie: synthetic-secret".into();
        let rows = [
            row,
            Record::new(Level::Warning, "https://example.invalid/synthetic-secret"),
        ];
        journal.write_batch(&rows, Limits { days: 0, ..policy })?;
        assert!(!journal.dir.exists());
        check_dir(&journal.dir)?;
        let legacy = journal.dir.join(format!("{}.log", policy.day - DAY));
        fs::write(&legacy, "01:02:03 [Info] old\n")?;
        let unrelated = journal.dir.join("86400.log");
        fs::write(&unrelated, "01:02:03 [Info] old\nother\n")?;
        let collision = journal.dir.join(format!("jetclash-{}-1.log", policy.day));
        fs::write(&collision, "foreign")?;
        journal.write_batch(&rows, policy)?;
        assert!(legacy.exists());
        let current = journal.dir.join(format!("jetclash-{}-2.log", policy.day));
        let current_gz = journal
            .dir
            .join(format!("jetclash-{}-2.log.gz", policy.day));
        let text = fs::read_to_string(&current)?;
        assert!(
            text.contains("redacted")
                && text.contains("[URL]")
                && !text.contains("synthetic-secret")
        );
        policy.day += DAY;
        journal.write_batch(&rows, policy)?;
        assert!(!legacy.exists() && !current.exists() && current_gz.exists());
        policy.days = 1;
        journal.write_batch(&rows, policy)?;
        assert!(!current_gz.exists());
        assert!(unrelated.exists());
        assert_eq!(fs::read_to_string(collision)?, "foreign");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn log_links_never_receive_writes_or_cleanup() -> io::Result<()> {
        use std::os::unix::fs::{MetadataExt, symlink};
        let root = tempfile::tempdir()?;
        let target = tempfile::tempdir()?;
        let mut journal = Journal::new(root.path());
        let mut policy = limits();
        let rows = [Record::new(Level::Info, "sample")];
        symlink(target.path(), &journal.dir)?;
        assert!(journal.write_batch(&rows, policy).is_err());
        assert_eq!(fs::read_dir(target.path())?.count(), 0);
        fs::remove_file(&journal.dir)?;
        journal.write_batch(&rows, policy)?;
        let path = journal.dir.join(format!("jetclash-{}-1.log", policy.day));
        assert_eq!(path.metadata()?.mode() & 0o777, 0o600);
        let original = fs::read(&path)?;
        fs::hard_link(&path, target.path().join("copy"))?;
        let link = journal.dir.join(format!("jetclash-{}-2.log", policy.day));
        symlink(&path, &link)?;
        journal.write_batch(&rows, policy)?;
        policy.day += 3 * DAY;
        journal.write_batch(&rows, policy)?;
        assert_eq!(fs::read(&path)?, original);
        assert!(link.is_symlink());
        Ok(())
    }
    #[test]
    fn redacts_links_credentials_and_terminal_escapes() {
        assert_eq!(
            scrub("\x1b[1;31mfailed: https://host/secret?q=token\x1b[0m"),
            "failed: [URL]"
        );
        for line in [
            "authorization: Bearer key_value",
            r#"{"password":"key_value"}"#,
            "PRIVATE-KEY=key_value",
            "pass\x00word=key_value",
            "Bearer\tkey_value",
        ] {
            assert!(!scrub(line).contains("key_value"));
        }
    }
}
