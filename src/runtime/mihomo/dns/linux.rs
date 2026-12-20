use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::Path;

/// Check both DNS transports for a child at an already validated address.
/// The child's net tables cover its entire network namespace, so a matching
/// row only counts if the child also holds the corresponding socket.
pub(super) fn owns(pid: u32, address: SocketAddr) -> bool {
    let root = format!("/proc/{pid}");
    let (tcp, udp, peer) = if address.is_ipv4() {
        ("tcp", "udp", "00000000:0000")
    } else {
        ("tcp6", "udp6", "00000000000000000000000000000000:0000")
    };
    let local = proc_endpoint(address);
    // TCP_LISTEN and TCP_CLOSE (unconnected UDP), respectively.
    [(tcp, "0A"), (udp, "07")]
        .into_iter()
        .all(|(table, state)| {
            let Ok(file) = File::open(format!("{root}/net/{table}")) else {
                return false;
            };
            BufReader::new(file)
                .lines()
                .map_while(Result::ok)
                .filter_map(|line| matching_inode(&line, &local, peer, state))
                .any(|inode| holds_socket(Path::new(&root), inode))
        })
}

fn holds_socket(root: &Path, inode: u64) -> bool {
    let Ok(entries) = fs::read_dir(root.join("fd")) else {
        return false;
    };
    let target = format!("socket:[{inode}]");
    entries
        .flatten()
        .filter_map(|entry| fs::read_link(entry.path()).ok())
        .any(|link| link == Path::new(&target))
}

fn matching_inode(row: &str, local: &str, peer: &str, state: &str) -> Option<u64> {
    let mut fields = row.split_ascii_whitespace();
    fields.next()?; // slot
    if fields.next()? != local || fields.next()? != peer || fields.next()? != state {
        return None;
    }
    // Skip queues, timer, retransmits, uid and timeout.
    fields.nth(5)?.parse().ok().filter(|&inode| inode != 0)
}

fn proc_endpoint(address: SocketAddr) -> String {
    // Linux prints each 32-bit address word in native order, even for IPv6.
    let ip = match address {
        SocketAddr::V4(v4) => format!("{:08X}", u32::from_ne_bytes(v4.ip().octets())),
        SocketAddr::V6(v6) => {
            let mut ip = String::with_capacity(32);
            for word in v6.ip().octets().as_chunks::<4>().0 {
                ip.push_str(&format!("{:08X}", u32::from_ne_bytes(*word)));
            }
            ip
        }
    };
    format!("{ip}:{:04X}", address.port())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_words_and_numeric_port() {
        let (v4, v6) = if cfg!(target_endian = "little") {
            ("0100007F:0035", "B80D012004030201080706050C0B0A09:14E9")
        } else {
            ("7F000001:0035", "20010DB80102030405060708090A0B0C:14E9")
        };
        assert_eq!(proc_endpoint("127.0.0.1:53".parse().unwrap()), v4);
        let addr = "[2001:db8:102:304:506:708:90a:b0c]:5353".parse().unwrap();
        assert_eq!(proc_endpoint(addr), v6);
    }

    #[test]
    fn requires_exact_endpoint_state_and_live_inode() {
        let local = "0100007F:0035";
        let peer = "00000000:0000";
        let tcp = "  1: 0100007F:0035 00000000:0000 0A 0:0 00:0 0 1000 0 12345 1";
        assert_eq!(matching_inode(tcp, local, peer, "0A"), Some(12345));
        assert_eq!(matching_inode(tcp, "0200007F:0035", peer, "0A"), None);
        assert_eq!(matching_inode(tcp, "0100007F:0036", peer, "0A"), None);
        assert_eq!(matching_inode(tcp, local, peer, "07"), None);
        let udp = tcp.replace("0A", "07");
        assert_eq!(matching_inode(&udp, local, peer, "07"), Some(12345));
        let connected = udp.replace(peer, "0200007F:0035");
        assert_eq!(matching_inode(&connected, local, peer, "07"), None);
        for inode in ["0", "invalid", ""] {
            let row = udp.replace("12345 1", inode);
            assert_eq!(matching_inode(&row, local, peer, "07"), None);
        }
    }
}
