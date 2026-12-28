//! Loopback sockets shared by native core tests and integration tests.
use anyhow::{Context, Result, bail};
use std::{
    collections::HashSet,
    io::{self, ErrorKind},
    net::{IpAddr, TcpListener, UdpSocket},
};

// Validation compares numbers even across protocols and address families.
// Remember them after releasing a listener for startup.
#[derive(Default)]
pub(crate) struct FixturePorts {
    pub(crate) used: HashSet<u16>,
    #[cfg(any(target_os = "macos", windows))]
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
        let mut last = io::Error::from(ErrorKind::AddrInUse);
        let conflict = |e: &io::Error| {
            e.kind() == ErrorKind::AddrInUse || (cfg!(windows) && e.raw_os_error() == Some(10013))
        };
        for _ in 0..64 {
            // Keep both the pair and its claim below the default dynamic range
            // on Windows and macOS. A run of TCP ports may be reserved for UDP.
            // The claim survives releasing the real pair for Mihomo.
            #[cfg(any(target_os = "macos", windows))]
            let candidate = 16384 + uuid::Uuid::new_v4().as_fields().1 % 16384;
            #[cfg(any(target_os = "macos", windows))]
            let claim = match Self::claim(candidate) {
                Ok(socket) => socket,
                Err(e) if conflict(&e) => {
                    last = e;
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            #[cfg(not(any(target_os = "macos", windows)))]
            let candidate = 0;
            let tcp = match TcpListener::bind((host, candidate)) {
                Ok(tcp) => tcp,
                Err(e) if conflict(&e) => {
                    last = e;
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            let port = tcp.local_addr()?.port();
            if !self.used.insert(port) {
                continue;
            }
            match UdpSocket::bind((host, port)) {
                Ok(udp) => {
                    #[cfg(any(target_os = "macos", windows))]
                    self.claims.push(claim);
                    return Ok((tcp, udp, port));
                }
                Err(e) if conflict(&e) => last = e,
                Err(e) => return Err(e.into()),
            }
        }
        Err(last).with_context(|| format!("no distinct TCP/UDP port on {host} after 64 attempts"))
    }

    #[cfg(any(target_os = "macos", windows))]
    pub(crate) fn claim(port: u16) -> std::io::Result<UdpSocket> {
        UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, port + 16384))
    }
}
