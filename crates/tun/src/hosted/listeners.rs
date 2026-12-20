//! Passive listener checks. A successful TCP connect cannot establish that
//! our child owns the port, or that it also opened its UDP socket.
use super::Policy;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

#[cfg(any(windows, test))]
#[path = "sockets.rs"]
mod windows;

const TCP: u8 = 1;
const UDP: u8 = 2;
const BOTH: u8 = TCP | UDP;
pub(super) const MAX_FORWARDS: usize = 64;

// Also consumed by native/macos/sockets.c. A zero length means a wildcard
// bind (Go may allocate an IPv6 dual-stack socket for 0.0.0.0).
#[repr(C)]
#[derive(Clone, Copy)]
struct Endpoint {
    ip: [u8; 16],
    port: u16,
    len: u8,
    required: u8,
}

impl Endpoint {
    fn new(ip: IpAddr, port: u16, required: u8) -> Self {
        let mut entry = Self {
            ip: [0; 16],
            port,
            len: 0,
            required,
        };
        match ip {
            ip if ip.is_unspecified() => {}
            IpAddr::V4(ip) => {
                entry.ip[..4].copy_from_slice(&ip.octets());
                entry.len = 4;
            }
            IpAddr::V6(ip) => {
                entry.ip = ip.octets();
                entry.len = 16;
            }
        }
        entry
    }
}

/// The proxy and DNS ports are fixed for a lease. VLESS gateway ports can
/// rotate on reload and are checked as part of that same transaction.
pub struct Listeners(Vec<Endpoint>);

impl Listeners {
    pub(super) fn new(policy: &Policy, forwards: impl Iterator<Item = u16>) -> Option<Self> {
        let local = Ipv4Addr::LOCALHOST.into();
        let bind = if policy.lan {
            Ipv4Addr::UNSPECIFIED.into()
        } else {
            local
        };
        let mut rows = vec![Endpoint::new(bind, policy.mixed, BOTH)];
        if let Some(port) = policy.http {
            rows.push(Endpoint::new(bind, port, TCP));
        }
        if let Some(port) = policy.socks {
            rows.push(Endpoint::new(bind, port, BOTH));
        }
        if let Some(addr) = policy.dns {
            rows.push(Endpoint::new(addr.ip(), addr.port(), BOTH));
        }
        rows.extend(forwards.map(|port| Endpoint::new(local, port, TCP)));
        rows.sort_unstable_by_key(|r| r.port);
        if rows.windows(2).any(|p| p[0].port == p[1].port) {
            return None;
        }
        Some(Self(rows))
    }

    pub fn owned_by(&self, pid: u32) -> bool {
        if pid <= 1 || self.0.is_empty() || self.0.len() > MAX_FORWARDS + 4 {
            return false;
        }
        let mut need = self.0.clone();
        #[cfg(target_os = "macos")]
        {
            unsafe extern "C" {
                fn jetclash_owns_listeners(pid: i32, rows: *mut Endpoint, count: usize) -> i32;
            }
            let Ok(pid) = i32::try_from(pid) else {
                return false;
            };
            // SAFETY: only this temporary array is modified by the synchronous
            // SDK shim, which never retains a pointer or opens a connection.
            unsafe { jetclash_owns_listeners(pid, need.as_mut_ptr(), need.len()) == 1 }
        }
        #[cfg(windows)]
        windows::inspect(pid, &mut need)
    }
}

pub fn owns_dns(pid: u32, address: SocketAddr) -> bool {
    if address.port() == 0
        || address.ip().is_unspecified()
        || matches!(address,SocketAddr::V6(addr) if addr.scope_id()!=0)
    {
        return false;
    }
    Listeners(vec![Endpoint::new(address.ip(), address.port(), BOTH)]).owned_by(pid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;
    use std::net::{TcpListener, UdpSocket};

    #[test]
    fn tcp_and_udp_are_checked_together_across_gateway_rotation() -> Result<()> {
        let ip = Ipv4Addr::LOCALHOST;
        let bind = || TcpListener::bind((ip, 0));
        let mixed = bind()?;
        let http = bind()?;
        let socks = bind()?;
        let forward = bind()?;
        let new_forward = bind()?;
        let dns = bind()?;
        let _mixed = UdpSocket::bind(mixed.local_addr()?)?;
        let socks_udp = UdpSocket::bind(socks.local_addr()?)?;
        let _dns = UdpSocket::bind(dns.local_addr()?)?;
        let mut policy = Policy {
            adapter: Default::default(),
            ipv6: true,
            lan: false,
            mixed: mixed.local_addr()?.port(),
            http: Some(http.local_addr()?.port()),
            socks: Some(socks.local_addr()?.port()),
            dns: Some(dns.local_addr()?),
        };
        let pid = std::process::id();
        let port = forward.local_addr()?.port();
        let next = new_forward.local_addr()?.port();
        let plan = |p: &Policy, fwd| Listeners::new(p, std::iter::once(fwd)).unwrap();
        assert!(Listeners::new(&policy, [port, port].into_iter()).is_none());
        assert!(Listeners::new(&policy, [policy.mixed].into_iter()).is_none());
        let before = plan(&policy, port);
        let after = plan(&policy, next);
        assert!(before.owned_by(pid) && after.owned_by(pid));
        assert!(!before.owned_by(0) && !before.owned_by(u32::MAX));
        policy.lan = true;
        assert!(!plan(&policy, port).owned_by(pid));
        drop(forward);
        assert!(!before.owned_by(pid) && after.owned_by(pid));
        drop(socks_udp);
        assert!(!after.owned_by(pid));
        Ok(())
    }
}
