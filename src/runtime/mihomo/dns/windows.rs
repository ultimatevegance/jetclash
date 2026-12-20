use std::net::SocketAddr;
use windows_sys::Win32::{
    Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR},
    NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
        MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER,
        UDP_TABLE_OWNER_PID,
    },
    Networking::WinSock::{AF_INET, AF_INET6},
};

/// IP Helper reports the UDP bind owner, but exposes no UDP peer or connection state.
pub(super) fn owns(pid: u32, address: SocketAddr) -> bool {
    if pid == 0 || address.port() == 0 || address.ip().is_unspecified() {
        return false;
    }

    // The low WORD of dwLocalPort is in network byte order.
    let port = address.port().to_be();
    match address {
        SocketAddr::V4(addr) => {
            let matches = |owner, ip, local_port: u32| {
                owner == pid
                    && ip == u32::from_ne_bytes(addr.ip().octets())
                    && local_port as u16 == port
            };
            Table::Tcp.contains(AF_INET, |buf| {
                rows!(buf, MIB_TCPROW_OWNER_PID)
                    .iter()
                    .any(|r| matches(r.dwOwningPid, r.dwLocalAddr, r.dwLocalPort))
            }) && Table::Udp.contains(AF_INET, |buf| {
                rows!(buf, MIB_UDPROW_OWNER_PID)
                    .iter()
                    .any(|r| matches(r.dwOwningPid, r.dwLocalAddr, r.dwLocalPort))
            })
        }
        SocketAddr::V6(addr) if addr.scope_id() == 0 => {
            let matches = |owner, ip, local_port: u32| {
                owner == pid && ip == addr.ip().octets() && local_port as u16 == port
            };
            Table::Tcp.contains(AF_INET6, |buf| {
                rows!(buf, MIB_TCP6ROW_OWNER_PID).iter().any(|r| {
                    r.dwLocalScopeId == 0 && matches(r.dwOwningPid, r.ucLocalAddr, r.dwLocalPort)
                })
            }) && Table::Udp.contains(AF_INET6, |buf| {
                rows!(buf, MIB_UDP6ROW_OWNER_PID).iter().any(|r| {
                    r.dwLocalScopeId == 0 && matches(r.dwOwningPid, r.ucLocalAddr, r.dwLocalPort)
                })
            })
        }
        SocketAddr::V6(_) => false,
    }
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
use rows;

enum Table {
    Tcp,
    Udp,
}

impl Table {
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
