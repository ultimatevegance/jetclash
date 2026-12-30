//! Transfer a single descriptor on the authenticated lifetime socket. Use SCM_RIGHTS
//! rather than a path, environment variable or an integer from another process.
use anyhow::{Result, bail, ensure};
use nix::sys::socket::{ControlMessage, ControlMessageOwned, MsgFlags, recvmsg, sendmsg};
use std::{
    io::{IoSlice, IoSliceMut},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::net::UnixStream,
    },
};

pub(super) fn send(channel: &UnixStream, file: Option<OwnedFd>) -> Result<()> {
    channel.set_write_timeout(Some(super::START_TIMEOUT))?;
    let fds = [file.as_ref().map_or(-1, AsRawFd::as_raw_fd)];
    let rights = [ControlMessage::ScmRights(&fds)];
    let tag = [u8::from(file.is_some())];
    let written = sendmsg::<()>(
        channel.as_raw_fd(),
        &[IoSlice::new(&tag)],
        if file.is_some() { &rights } else { &[] },
        MsgFlags::empty(),
        None,
    )?;
    ensure!(written == 1, "Missing supervisor startup frame");
    Ok(())
}

pub(super) fn receive(channel: &UnixStream) -> Result<Option<OwnedFd>> {
    #[cfg(target_os = "linux")]
    channel.set_read_timeout(Some(super::START_TIMEOUT))?;
    #[cfg(target_os = "macos")]
    channel.set_read_timeout(Some(std::time::Duration::from_secs(1)))?;
    let mut tag = [0];
    let mut data = [IoSliceMut::new(&mut tag)];
    // nix cannot expose any received rights on MSG_CTRUNC. Reserve enough
    // space for a full rights message (Linux SCM_MAX_FD is 253; Darwin's
    // local socket limit is smaller), even though we accept only one fd.
    let mut control = nix::cmsg_space!([RawFd; 256]);
    #[cfg(target_os = "linux")]
    let flags = MsgFlags::MSG_CMSG_CLOEXEC;
    #[cfg(target_os = "macos")]
    let flags = MsgFlags::empty();
    let msg = recvmsg::<()>(channel.as_raw_fd(), &mut data, Some(&mut control), flags)?;
    let mut passed = Vec::new();
    let mut unexpected = false;
    for item in msg.cmsgs()? {
        let ControlMessageOwned::ScmRights(fds) = item else {
            unexpected = true;
            continue;
        };
        for fd in fds {
            // SAFETY: SCM_RIGHTS transfers a newly allocated descriptor. The
            // single-threaded supervisor does not fork before validation.
            passed.push(unsafe { OwnedFd::from_raw_fd(fd) });
        }
    }
    ensure!(!unexpected, "Unexpected supervisor control message");
    ensure!(msg.bytes == 1, "Incomplete supervisor startup frame");
    channel.set_read_timeout(None)?;
    match (tag[0], passed.len()) {
        (0, 0) => Ok(None),
        (1, 1) => Ok(passed.pop()),
        _ => bail!("Unexpected supervisor descriptor count"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absent_descriptor_transfers_no_rights() -> Result<()> {
        let (a, b) = UnixStream::pair()?;
        send(&a, None)?;
        assert!(receive(&b)?.is_none());
        Ok(())
    }

    #[test]
    fn surplus_rights_are_all_released_even_with_an_invalid_tag() -> Result<()> {
        use std::io::Read;
        for (tag, count) in [(0, 1), (1, 2), (1, 8), (255, 8)] {
            let (a, b) = UnixStream::pair()?;
            let (fake, mut peer) = UnixStream::pair()?;
            peer.set_read_timeout(Some(std::time::Duration::from_secs(1)))?;
            let fds = vec![fake.as_raw_fd(); count];
            sendmsg::<()>(
                a.as_raw_fd(),
                &[IoSlice::new(&[tag])],
                &[ControlMessage::ScmRights(&fds)],
                MsgFlags::empty(),
                None,
            )?;
            drop(fake);
            assert!(receive(&b).is_err());
            assert_eq!(peer.read(&mut [0])?, 0);
        }
        Ok(())
    }

    #[test]
    fn no_launch_on_missing_or_malformed_rights() -> Result<()> {
        use std::io::Write;
        for bytes in [b"".as_slice(), &[1], &[2]] {
            let (mut a, b) = UnixStream::pair()?;
            a.write_all(bytes)?;
            drop(a);
            assert!(receive(&b).is_err());
        }
        Ok(())
    }
}
