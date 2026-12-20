//! IP Helper reports the UDP bind owner, but exposes no UDP peer or
//! connection state. Parse each necessary family/transport table just once.
use super::{Endpoint, TCP, UDP};
#[cfg(windows)]
use windows_sys::Win32::{
    Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR},
    NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, TCP_TABLE_OWNER_PID_LISTENER, UDP_TABLE_OWNER_PID,
    },
};
use windows_sys::Win32::{
    NetworkManagement::IpHelper::{
        MIB_TCP_STATE_LISTEN, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID, MIB_UDP6ROW_OWNER_PID,
        MIB_UDPROW_OWNER_PID,
    },
    Networking::WinSock::{AF_INET, AF_INET6},
};

#[cfg(windows)]
pub(super) fn inspect(pid: u32, need: &mut [Endpoint]) -> bool {
    for (family, len) in [(AF_INET, 4), (AF_INET6, 16)] {
        for table in [Table::Tcp, Table::Udp] {
            if need
                .iter()
                .any(|row| (row.len == 0 || row.len == len) && row.required & table.bit() != 0)
                && !table.contains(family, |buf| table.scan(family, buf, pid, need))
            {
                return false;
            }
        }
    }
    need.iter().all(|row| row.required == 0)
}

// All four OWNER_PID tables start with a DWORD count followed by DWORD-aligned rows.
macro_rules! rows {
    ($buf:expr, $row:ty) => {{
        let Some((&count, data)) = $buf.split_first() else {
            return false;
        };
        // SAFETY: These repr(C) rows contain only u32 and byte arrays. Every bit
        // pattern is valid, and align_to only returns complete rows within data.
        let (prefix, rows, _) = unsafe { data.align_to::<$row>() };
        if !prefix.is_empty() || count as usize > rows.len() {
            return false;
        }
        &rows[..count as usize]
    }};
}

#[derive(Clone, Copy)]
enum Table {
    Tcp,
    Udp,
}

impl Table {
    fn bit(self) -> u8 {
        match self {
            Self::Tcp => TCP,
            Self::Udp => UDP,
        }
    }

    fn scan(self, family: u16, buf: &[u32], pid: u32, need: &mut [Endpoint]) -> bool {
        let mut observe = |owner, ip: &[u8], local_port: u32| {
            if owner != pid {
                return;
            }
            // Only the low WORD is defined and it is in network byte order.
            let port = u16::from_be(local_port as u16);
            if let Ok(i) = need.binary_search_by_key(&port, |row| row.port) {
                let row = &mut need[i];
                if (row.len == 0 || row.len as usize == ip.len()) && &row.ip[..ip.len()] == ip {
                    row.required &= !self.bit();
                }
            }
        };
        match (family, self) {
            (AF_INET, Self::Tcp) => {
                for r in rows!(buf, MIB_TCPROW_OWNER_PID) {
                    if r.dwState == MIB_TCP_STATE_LISTEN as u32 {
                        observe(r.dwOwningPid, &r.dwLocalAddr.to_ne_bytes(), r.dwLocalPort);
                    }
                }
            }
            (AF_INET, Self::Udp) => {
                for r in rows!(buf, MIB_UDPROW_OWNER_PID) {
                    observe(r.dwOwningPid, &r.dwLocalAddr.to_ne_bytes(), r.dwLocalPort);
                }
            }
            (AF_INET6, Self::Tcp) => {
                for r in rows!(buf, MIB_TCP6ROW_OWNER_PID) {
                    if r.dwState == MIB_TCP_STATE_LISTEN as u32 && r.dwLocalScopeId == 0 {
                        observe(r.dwOwningPid, &r.ucLocalAddr, r.dwLocalPort);
                    }
                }
            }
            (AF_INET6, Self::Udp) => {
                for r in rows!(buf, MIB_UDP6ROW_OWNER_PID) {
                    if r.dwLocalScopeId == 0 {
                        observe(r.dwOwningPid, &r.ucLocalAddr, r.dwLocalPort);
                    }
                }
            }
            _ => return false,
        }
        true
    }

    #[cfg(windows)]
    fn contains(self, family: u16, check: impl FnOnce(&[u32]) -> bool) -> bool {
        let mut buf = Vec::<u32>::new();
        let mut bytes = 0u32;
        // Initial sizing query plus bounded retries if endpoints change between calls.
        for _ in 0..4 {
            let ptr = if buf.is_empty() {
                std::ptr::null_mut()
            } else {
                buf.as_mut_ptr().cast()
            };
            // SAFETY: The sizing call accepts null. Otherwise buf is DWORD-aligned
            // and holds at least `bytes` writable bytes for this synchronous call.
            let status = unsafe {
                match self {
                    Self::Tcp => GetExtendedTcpTable(
                        ptr,
                        &mut bytes,
                        0,
                        family.into(),
                        TCP_TABLE_OWNER_PID_LISTENER,
                        0,
                    ),
                    Self::Udp => GetExtendedUdpTable(
                        ptr,
                        &mut bytes,
                        0,
                        family.into(),
                        UDP_TABLE_OWNER_PID,
                        0,
                    ),
                }
            };
            let len = bytes as usize;
            match status {
                NO_ERROR if len <= size_of_val(buf.as_slice()) => {
                    return check(&buf[..len / size_of::<u32>()]);
                }
                ERROR_INSUFFICIENT_BUFFER if (1..=16 * 1024 * 1024).contains(&len) => {
                    let words = len.div_ceil(size_of::<u32>());
                    if buf.try_reserve(words.saturating_sub(buf.len())).is_err() {
                        return false;
                    }
                    buf.resize(words, 0);
                }
                _ => return false,
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    const PID: u32 = 987;
    const PORT: u16 = 15053;

    #[test]
    fn owner_pid_tables_require_exact_family_transport_port_and_scope() {
        let local4 = Ipv4Addr::LOCALHOST;
        let local6 = Ipv6Addr::LOCALHOST;
        let mut want = [
            Endpoint::new(local4.into(), PORT, super::super::BOTH),
            Endpoint::new(local6.into(), PORT + 1, super::super::BOTH),
            Endpoint::new(Ipv4Addr::UNSPECIFIED.into(), PORT + 2, TCP),
        ];
        let port = |p: u16| u32::from(p.to_be()) | 0xf123_0000;
        let ip = u32::from_ne_bytes(local4.octets());
        let listening = MIB_TCP_STATE_LISTEN as u32;
        let mut tcp4 = [1, listening, ip, port(PORT), 0, 0, PID];
        let udp4 = [1, ip, port(PORT), PID];
        let last = u32::from_ne_bytes([0, 0, 0, 1]);
        let mut tcp6 = [
            1,
            0,
            0,
            0,
            last,
            0,
            port(PORT + 1),
            0,
            0,
            0,
            0,
            0,
            0,
            listening,
            PID,
        ];
        let mut udp6 = [1, 0, 0, 0, last, 0, port(PORT + 1), PID];
        for (family, table, buf) in [
            (AF_INET, Table::Tcp, tcp4.as_slice()),
            (AF_INET, Table::Udp, &udp4),
            (AF_INET6, Table::Tcp, &tcp6),
            (AF_INET6, Table::Udp, &udp6),
        ] {
            for n in 0..buf.len() {
                assert!(!table.scan(family, &buf[..n], PID, &mut want));
            }
            assert!(table.scan(family, buf, PID + 1, &mut want));
            let mut oversized = buf.to_vec();
            oversized[0] = u32::MAX;
            assert!(!table.scan(family, &oversized, PID, &mut want));
        }
        tcp4[1] = 5; // established, not listening
        assert!(Table::Tcp.scan(AF_INET, &tcp4, PID, &mut want));
        tcp4[1] = listening;
        tcp4[2] = 0;
        assert!(Table::Tcp.scan(AF_INET, &tcp4, PID, &mut want));
        tcp4[2] = ip;
        tcp6[5] = 1;
        udp6[5] = 1;
        assert!(Table::Tcp.scan(AF_INET6, &tcp6, PID, &mut want));
        assert!(Table::Udp.scan(AF_INET6, &udp6, PID, &mut want));
        assert!(Table::Udp.scan(AF_INET, &[1, ip, port(PORT + 1), PID], PID, &mut want));
        assert_eq!(want.map(|r| r.required), [3, 3, 1]);
        tcp6[5] = 0;
        udp6[5] = 0;
        assert!(Table::Tcp.scan(AF_INET, &tcp4, PID, &mut want));
        assert!(Table::Udp.scan(AF_INET6, &udp6, PID, &mut want));
        assert_eq!(want.map(|r| r.required), [UDP, TCP, TCP]);
        assert!(Table::Udp.scan(AF_INET, &udp4, PID, &mut want));
        assert!(Table::Tcp.scan(AF_INET6, &tcp6, PID, &mut want));
        tcp6[6] = port(PORT + 2);
        assert!(Table::Tcp.scan(AF_INET6, &tcp6, PID, &mut want));
        assert_eq!(want[2].required, TCP);
        tcp6[4] = 0;
        assert!(Table::Tcp.scan(AF_INET6, &tcp6, PID, &mut want));
        assert_eq!(want.map(|r| r.required), [0; 3]);
    }
}
