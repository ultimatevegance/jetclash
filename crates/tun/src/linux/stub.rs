//! Check the configured resolver and live listeners without issuing DNS queries
//! or activating resolved through its D-Bus API.
use super::*;
use std::io::{BufRead, BufReader, Read};

const DYNAMIC: &str = "/run/systemd/resolve/stub-resolv.conf";
const STATIC: &str = "/usr/lib/systemd/resolv.conf";

fn stub_only(text: &str) -> bool {
    let mut found = false;
    for line in text.lines() {
        let mut fields = line
            .split(['#', ';'])
            .next()
            .unwrap_or("")
            .split_ascii_whitespace();
        if fields.next() == Some("nameserver") {
            if found || fields.next() != Some("127.0.0.53") || fields.next().is_some() {
                return false;
            }
            found = true;
        }
    }
    found && !text.contains('\0')
}

fn listener(line: &str, state: &str) -> Option<u64> {
    let mut fields = line.split_ascii_whitespace();
    // /proc/net/{udp,tcp}: IPv4 is printed in host byte order.
    let address = if cfg!(target_endian = "little") {
        "3500007F:0035"
    } else {
        "7F000035:0035"
    };
    if fields.nth(1)? != address || fields.nth(1)? != state {
        return None;
    }
    fields.nth(5)?.parse().ok()
}

fn check_listener(
    table: &str,
    state: &str,
    sockets: &std::collections::HashSet<u64>,
) -> Result<()> {
    let mut found = false;
    let mut reader = BufReader::new(fs::File::open(table)?.take(16 * 1024 * 1024));
    let mut line = String::new();
    while reader.read_line(&mut line)? != 0 {
        if let Some(inode) = listener(&line, state) {
            ensure!(sockets.contains(&inode), "foreign DNS stub listener");
            found = true;
        }
        line.clear();
    }
    ensure!(reader.get_ref().limit() != 0, "socket table too large");
    ensure!(found, "missing DNS stub listener");
    Ok(())
}

pub(super) fn check() -> Result<()> {
    let link = fs::symlink_metadata("/etc/resolv.conf")?;
    ensure!(
        link.is_symlink() && link.uid() == 0,
        "expected system resolver link"
    );
    let target = fs::canonicalize("/etc/resolv.conf")?;
    ensure!(
        target == Path::new(DYNAMIC) || target == Path::new(STATIC),
        "unsupported resolver"
    );
    let meta = target.symlink_metadata()?;
    ensure!(
        meta.is_file() && meta.len() <= 65536 && meta.mode() & 0o022 == 0,
        "invalid stub configuration"
    );
    ensure!(
        stub_only(&fs::read_to_string(target)?),
        "expected only 127.0.0.53"
    );

    let pid: i32 = network::tool(
        "/usr/bin/systemctl",
        &[
            "show",
            "--property=MainPID",
            "--value",
            "systemd-resolved.service",
        ],
    )?
    .trim()
    .parse()?;
    ensure!(pid > 1, "systemd-resolved inactive");
    identity(pid, "/usr/lib/systemd/systemd-resolved")?;
    let mut sockets = std::collections::HashSet::new();
    for entry in fs::read_dir(format!("/proc/{pid}/fd"))? {
        // Unrelated descriptors can disappear during enumeration.
        if let Ok(path) = fs::read_link(entry?.path())
            && let Some(s) = path.to_str()
            && let Some(s) = s.strip_prefix("socket:[").and_then(|s| s.strip_suffix(']'))
            && let Ok(inode) = s.parse::<u64>()
        {
            sockets.insert(inode);
        }
    }
    check_listener("/proc/net/udp", "07", &sockets)?;
    check_listener("/proc/net/tcp", "0A", &sockets)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exclusive_stub() {
        assert!(stub_only(
            "# resolved\nnameserver\t127.0.0.53 ; stub\noptions edns0 trust-ad\nsearch ."
        ));
        for bad in [
            "",
            "# nameserver 127.0.0.53",
            "nameserver 127.0.0.54",
            "nameserver 127.0.0.53\nnameserver ::1",
            "nameserver 127.0.0.53 extra",
            "nameserver 127.0.0.53\0",
        ] {
            assert!(!stub_only(bad));
        }
    }

    #[test]
    #[cfg(target_endian = "little")]
    fn exact_listener() {
        let row = "  2: 3500007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000 992 0 12345 1";
        assert_eq!(listener(row, "0A"), Some(12345));
        assert_eq!(listener(row, "07"), None);
        assert_eq!(listener(&row.replace("3500", "3600"), "0A"), None);
        assert_eq!(listener(&row.replace(":0035", ":0036"), "0A"), None);
    }
}
