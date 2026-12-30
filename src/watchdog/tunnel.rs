//! Linux's inherited TUN device must be validated before it can reach exec.
use anyhow::{Result, ensure};
use std::{
    io,
    os::{
        fd::{AsFd, AsRawFd, OwnedFd, RawFd},
        unix::{net::UnixStream, process::CommandExt},
    },
    process::Command,
};

pub(crate) const DEVICE_FD: RawFd = 3;

pub(super) fn receive(channel: &UnixStream) -> Result<Option<OwnedFd>> {
    let device = super::descriptor::receive(channel)?;
    if let Some(file) = &device {
        jetclash_tun::device_name(file.as_fd())?;
    }
    Ok(device)
}

pub(super) fn attach(cmd: &mut Command, device: OwnedFd) -> Result<()> {
    // The supervisor has already cloned stdin into its control socket. Leave
    // descriptor 3 reserved until fork, including while Rust sets up its
    // private exec error channel. Only the child overwrites this descriptor.
    // SAFETY: F_GETFD takes no third argument. F_SETFD operates on our own fd.
    unsafe {
        ensure!(
            libc::fcntl(DEVICE_FD, libc::F_GETFD) >= 0,
            "Missing reserved descriptor"
        );
        ensure!(
            libc::fcntl(device.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) == 0,
            "Cannot protect the device descriptor"
        );
    }
    cmd.env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin");
    // SAFETY: post-fork this closure only performs async-signal-safe fd
    // operations. The Command owns the captured descriptor through spawn().
    unsafe {
        cmd.pre_exec(move || {
            let source = device.as_raw_fd();
            let result = if source == DEVICE_FD {
                libc::fcntl(source, libc::F_SETFD, 0)
            } else {
                libc::dup2(source, DEVICE_FD)
            };
            if result < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::descriptor::send;
    use super::*;

    #[test]
    fn reject_non_device_and_close_the_received_copy() -> Result<()> {
        use std::io::Read;
        let (a, b) = UnixStream::pair()?;
        let (fake, mut peer) = UnixStream::pair()?;
        peer.set_read_timeout(Some(super::super::START_TIMEOUT))?;
        send(&a, Some(fake.into()))?;
        assert!(receive(&b).is_err());
        assert_eq!(peer.read(&mut [0])?, 0);
        Ok(())
    }
}
