use crate::{Options, platform};
use anyhow::{Context, Result, ensure};
use std::{
    ffi::CStr,
    os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd},
};

/// Verify the kernel device at both ends of the supervisor hand-off. A plain
/// file, pipe or an unrelated socket must not become Mihomo's input channel.
pub fn device_name(fd: BorrowedFd<'_>) -> Result<String> {
    #[cfg(target_os = "macos")]
    let name = {
        // <net/if_utun.h> UTUN_OPT_IFNAME is defined as 2 in the Darwin SDK.
        let mut name = [0_u8; libc::IFNAMSIZ];
        let mut length = name.len() as libc::socklen_t;
        // SAFETY: the borrowed descriptor stays open and the buffer has the
        // exact size advertised to getsockopt.
        let rc = unsafe {
            libc::getsockopt(
                fd.as_raw_fd(),
                libc::SYSPROTO_CONTROL,
                2,
                name.as_mut_ptr().cast(),
                &mut length,
            )
        };
        ensure!(
            rc == 0 && (1..=name.len()).contains(&(length as usize)),
            "Invalid utun socket"
        );
        name
    };
    #[cfg(target_os = "linux")]
    let name = {
        // SAFETY: TUNGETIFF writes one ifreq to a properly aligned output.
        let mut request = unsafe { std::mem::zeroed::<libc::ifreq>() };
        // SAFETY: the request remains valid through the synchronous ioctl.
        let rc = unsafe { libc::ioctl(fd.as_raw_fd(), libc::TUNGETIFF, &mut request) };
        ensure!(rc == 0, "Invalid TUN device");
        // SAFETY: TUNGETIFF sets the flag member of the ifreq union.
        let flags = unsafe { request.ifr_ifru.ifru_flags } as i32;
        let required = libc::IFF_TUN | libc::IFF_NO_PI;
        ensure!(
            flags & required == required && flags & (libc::IFF_TAP | libc::IFF_VNET_HDR) == 0,
            "Incompatible TUN flags"
        );
        request.ifr_name.map(|n| n as u8)
    };
    let name = CStr::from_bytes_until_nul(&name)?.to_str()?;
    ensure!(interface_name(name), "Invalid adapter name");
    #[cfg(target_os = "macos")]
    ensure!(
        name.strip_prefix("utun")
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit())),
        "Unexpected utun name"
    );
    Ok(name.to_owned())
}

fn interface_name(name: &str) -> bool {
    (1..libc::IFNAMSIZ).contains(&name.len())
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

/// A live connection to the privileged helper. One fresh channel per core
/// lifetime: a closed Go descriptor can never be reused for a new listener.
pub struct Session {
    inner: platform::Session,
    device: String,
    uplink: String,
    fd: Option<OwnedFd>,
    phase: Phase,
}

#[derive(PartialEq, Eq)]
enum Phase {
    Prepared,
    Active,
    Stopping,
    Stopped,
}

impl Session {
    pub fn prepare(options: Options) -> Result<Self> {
        ensure!((1280..=9000).contains(&options.mtu), "Invalid adapter MTU");
        let (inner, fd, device, uplink) = platform::Session::prepare(options)?;
        let session = Self {
            inner,
            device,
            uplink,
            fd: Some(fd),
            phase: Phase::Prepared,
        };
        let fd = session.fd.as_ref().context("Missing device")?;
        // SAFETY: F_GETFD takes no third argument, and fd is borrowed above.
        let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
        ensure!(
            flags >= 0 && flags & libc::FD_CLOEXEC != 0,
            "Inheritable device descriptor"
        );
        ensure!(
            device_name(fd.as_fd())? == session.device,
            "Unexpected tunnel interface"
        );
        ensure!(
            interface_name(&session.uplink)
                && session.uplink != session.device
                && !matches!(session.uplink.as_str(), "lo" | "lo0")
                && !session.uplink.starts_with("utun"),
            "Unexpected outbound interface"
        );
        Ok(session)
    }

    pub fn device(&self) -> &str {
        &self.device
    }

    pub fn uplink(&self) -> &str {
        &self.uplink
    }

    pub fn take_device(&mut self) -> Result<OwnedFd> {
        ensure!(self.phase == Phase::Prepared, "No pending TUN preparation");
        self.fd.take().context("Device already transferred")
    }

    /// The caller has checked the new unprivileged core's authenticated
    /// listener, selection and device identity. Only now take over routing.
    pub fn commit(&mut self) -> Result<()> {
        ensure!(
            self.phase == Phase::Prepared && self.fd.is_none(),
            "Device not transferred"
        );
        self.phase = Phase::Stopping;
        self.inner.commit()?;
        self.inner.check()?;
        self.phase = Phase::Active;
        Ok(())
    }

    pub fn check(&mut self) -> Result<()> {
        ensure!(self.phase == Phase::Active, "No active TUN lease");
        self.inner.check()
    }

    pub fn stop(&mut self) -> Result<()> {
        if self.phase != Phase::Stopped {
            self.phase = Phase::Stopping;
            drop(self.fd.take());
            self.inner.stop()?;
            self.phase = Phase::Stopped;
        }
        Ok(())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unrelated_descriptors_are_never_devices() {
        let file = std::fs::File::open("/dev/null").unwrap();
        let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
        for fd in [file.as_fd(), a.as_fd(), b.as_fd()] {
            assert!(device_name(fd).is_err());
        }
    }

    #[test]
    fn reject_invalid_mtu_before_opening_a_channel() {
        for mtu in [0, 1279, 9001, u16::MAX] {
            assert!(Session::prepare(Options { ipv6: true, mtu }).is_err());
        }
    }

    #[test]
    fn interfaces_are_short_ascii_names() {
        for name in ["en0", "utun18", "enp4s0.31", "jc_tun-0"] {
            assert!(interface_name(name));
        }
        for name in [
            "",
            "-interface",
            "utun0\n",
            "en0\0",
            "en0:2",
            "a b",
            "1234567890123456",
        ] {
            assert!(!interface_name(name));
        }
    }
}
