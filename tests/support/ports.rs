//! Loopback sockets shared by native core tests and integration tests.
use anyhow::{Result, bail};
use std::{
    collections::HashSet,
    io::ErrorKind,
    net::{IpAddr, TcpListener, UdpSocket},
};

// Validation compares numbers even across protocols and address families.
// Remember them after releasing a listener for startup.
#[derive(Default)]
pub(crate) struct FixturePorts {
    pub(crate) used: HashSet<u16>,
    #[cfg(target_os = "macos")]
    claims: Vec<UdpSocket>,
}

impl FixturePorts {
    pub(crate) fn udp(&mut self, host: impl Into<IpAddr>) -> Result<UdpSocket> {
        let host = host.into();
        for _ in 0..64 {
            let udp = UdpSocket::bind((host, 0))?;
            if self.used.insert(udp.local_addr()?.port()) {
                return Ok(udp);
            }
        }
        bail!("no distinct UDP port on {host}")
    }

    pub(crate) fn pair(
        &mut self,
        host: impl Into<IpAddr>,
    ) -> Result<(TcpListener, UdpSocket, u16)> {
        let host = host.into();
        for _ in 0..64 {
            // Darwin assigns outbound ports from 49152..=65535 by default.
            // Keep a separate loopback claim in 32768..49152 while releasing
            // the real pair for Mihomo. Parallel fixtures cannot pick it up.
            #[cfg(target_os = "macos")]
            let candidate = 16384 + uuid::Uuid::new_v4().as_fields().1 % 16384;
            #[cfg(target_os = "macos")]
            let claim = match Self::claim(candidate) {
                Ok(socket) => socket,
                Err(e) if e.kind() == ErrorKind::AddrInUse => continue,
                Err(e) => return Err(e.into()),
            };
            #[cfg(not(target_os = "macos"))]
            let candidate = 0;
            let tcp = match TcpListener::bind((host, candidate)) {
                Ok(tcp) => tcp,
                Err(e) if e.kind() == ErrorKind::AddrInUse => continue,
                Err(e) => return Err(e.into()),
            };
            let port = tcp.local_addr()?.port();
            if !self.used.insert(port) {
                continue;
            }
            match UdpSocket::bind((host, port)) {
                Ok(udp) => {
                    #[cfg(target_os = "macos")]
                    self.claims.push(claim);
                    return Ok((tcp, udp, port));
                }
                Err(e) if e.kind() == ErrorKind::AddrInUse => continue,
                Err(e) => return Err(e.into()),
            }
        }
        bail!("no distinct TCP/UDP port on {host}")
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn claim(port: u16) -> std::io::Result<UdpSocket> {
        UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, port + 16384))
    }
}
