use super::*;
use std::mem::{size_of, size_of_val, zeroed};
use std::os::{
    fd::{AsRawFd, FromRawFd},
    unix::fs::{FileTypeExt, PermissionsExt},
};
use std::ptr;

pub(crate) struct Channel(OwnedFd);

fn checked(n: i32) -> io::Result<i32> {
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n)
    }
}

fn addr() -> libc::sockaddr_un {
    // Linux pathname address, including its trailing NUL.
    let mut a: libc::sockaddr_un = unsafe { zeroed() };
    a.sun_family = libc::AF_UNIX as _;
    for (dst, src) in a.sun_path.iter_mut().zip(SOCKET.bytes()) {
        *dst = src as _;
    }
    a
}

impl Channel {
    pub(super) fn raw(&self) -> i32 {
        self.0.as_raw_fd()
    }

    fn new() -> Result<Self> {
        let fd = checked(unsafe {
            libc::socket(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                0,
            )
        })?;
        Ok(Self(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    fn timeout(&self, opt: i32, seconds: u32) -> Result<()> {
        let tv = libc::timeval {
            tv_sec: seconds as _,
            tv_usec: 0,
        };
        // SAFETY: the socket and the timeval are valid for this call.
        checked(unsafe {
            libc::setsockopt(
                self.raw(),
                libc::SOL_SOCKET,
                opt,
                ptr::from_ref(&tv).cast(),
                size_of_val(&tv) as _,
            )
        })?;
        Ok(())
    }

    fn timed(self, seconds: u32) -> Result<Self> {
        unsafe {
            checked(libc::fcntl(self.raw(), libc::F_SETFL, 0))?;
        }
        self.timeout(libc::SO_RCVTIMEO, seconds)?;
        self.timeout(libc::SO_SNDTIMEO, 2)?;
        Ok(self)
    }

    pub(super) fn connect() -> Result<Self> {
        ensure!(trusted(RUN)?.is_dir(), "invalid runtime directory");
        let m = fs::symlink_metadata(SOCKET)?;
        ensure!(
            m.uid() == 0 && m.file_type().is_socket(),
            "invalid endpoint"
        );
        let c = Self::new()?;
        let a = addr();
        checked(unsafe { libc::connect(c.raw(), ptr::from_ref(&a).cast(), size_of_val(&a) as _) })?;
        ensure!(c.peer()?.uid == 0, "untrusted daemon");
        c.timed(20)
    }

    pub(super) fn listen() -> Result<Self> {
        ensure!(trusted(RUN)?.is_dir(), "invalid runtime directory");
        // RuntimeDirectory is created and removed by systemd. Never unlink a socket here.
        let c = Self::new()?;
        let a = addr();
        let yes = 1i32;
        unsafe {
            checked(libc::setsockopt(
                c.raw(),
                libc::SOL_SOCKET,
                libc::SO_PASSCRED,
                ptr::from_ref(&yes).cast(),
                4,
            ))?;
            checked(libc::bind(
                c.raw(),
                ptr::from_ref(&a).cast(),
                size_of_val(&a) as _,
            ))?;
            checked(libc::listen(c.raw(), 8))?;
        }
        fs::set_permissions(SOCKET, fs::Permissions::from_mode(0o666))?;
        Ok(c)
    }

    pub(super) fn accept(&self) -> io::Result<Self> {
        let fd = checked(unsafe {
            libc::accept4(
                self.raw(),
                ptr::null_mut(),
                ptr::null_mut(),
                libc::SOCK_CLOEXEC,
            )
        })?;
        Self(unsafe { OwnedFd::from_raw_fd(fd) })
            .timed(2)
            .map_err(io::Error::other)
    }

    pub(super) fn peer(&self) -> Result<libc::ucred> {
        let mut cred: libc::ucred = unsafe { zeroed() };
        let mut len = size_of_val(&cred) as libc::socklen_t;
        checked(unsafe {
            libc::getsockopt(
                self.raw(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                ptr::from_mut(&mut cred).cast(),
                &mut len,
            )
        })?;
        ensure!(
            len as usize == size_of_val(&cred) && cred.pid > 0,
            "invalid peer"
        );
        Ok(cred)
    }

    pub(super) fn peer_pidfd(&self) -> Result<OwnedFd> {
        let mut pidfd = -1i32;
        let mut len = 4;
        // Linux 6.5, asm-generic/socket.h (not yet exposed in libc).
        const SO_PEERPIDFD: i32 = 77;
        checked(unsafe {
            libc::getsockopt(
                self.raw(),
                libc::SOL_SOCKET,
                SO_PEERPIDFD,
                ptr::from_mut(&mut pidfd).cast(),
                &mut len,
            )
        })?;
        ensure!(pidfd >= 0 && len == 4, "invalid pidfd");
        Ok(unsafe { OwnedFd::from_raw_fd(pidfd) })
    }

    pub(super) fn call(&self, op: u8) -> Result<u8> {
        // A renewal may arrive during the broker's five-second network audit.
        // A stalled broker must not keep the core alive for the much longer
        // prepare/commit budget. Stop can wait for the audit and rollback.
        let seconds = match op {
            STATUS | CHECK => 6,
            COMMIT => 22,
            STOP => 17,
            _ => anyhow::bail!("invalid control operation"),
        };
        self.timeout(libc::SO_RCVTIMEO, seconds)?;
        self.send(&frame(op), None)?;
        let (msg, _, _) = self.recv(false)?;
        if msg == receipt(op) {
            return Ok(READY);
        }
        ensure!(
            matches!(msg[0], BUSY | DENIED | FAILED) && msg == frame(msg[0]),
            "invalid response"
        );
        Ok(msg[0])
    }

    pub(super) fn send(&self, data: &Frame, file: Option<&OwnedFd>) -> Result<()> {
        let mut iov = libc::iovec {
            iov_base: data.as_ptr().cast_mut().cast(),
            iov_len: data.len(),
        };
        let mut ctrl = [0usize; 16];
        // msghdr borrows aligned control storage and a complete, fixed-size packet.
        unsafe {
            let mut hdr: libc::msghdr = zeroed();
            hdr.msg_iov = &mut iov;
            hdr.msg_iovlen = 1;
            if let Some(fd) = file {
                hdr.msg_control = ctrl.as_mut_ptr().cast();
                hdr.msg_controllen = libc::CMSG_SPACE(4) as _;
                let h = libc::CMSG_FIRSTHDR(&hdr);
                (*h).cmsg_level = libc::SOL_SOCKET;
                (*h).cmsg_type = libc::SCM_RIGHTS;
                (*h).cmsg_len = libc::CMSG_LEN(4) as _;
                libc::CMSG_DATA(h)
                    .cast::<i32>()
                    .write_unaligned(fd.as_raw_fd());
            }
            ensure!(
                libc::sendmsg(self.raw(), &hdr, libc::MSG_NOSIGNAL) == data.len() as isize,
                "packet send failed"
            );
        }
        Ok(())
    }

    pub(super) fn recv(
        &self,
        allow_fd: bool,
    ) -> Result<(Frame, Option<OwnedFd>, Option<libc::ucred>)> {
        let mut data = [0u8; size_of::<Frame>()];
        let mut ctrl = [0usize; 16];
        let mut iov = libc::iovec {
            iov_base: data.as_mut_ptr().cast(),
            iov_len: data.len(),
        };
        let mut fds = Vec::new();
        let mut cred = None;
        let mut unknown = false;
        // Adopt ALL delivered descriptors before any error return (including truncation).
        unsafe {
            let mut hdr: libc::msghdr = zeroed();
            hdr.msg_iov = &mut iov;
            hdr.msg_iovlen = 1;
            hdr.msg_control = ctrl.as_mut_ptr().cast();
            hdr.msg_controllen = size_of_val(&ctrl) as _;
            let n = libc::recvmsg(self.raw(), &mut hdr, libc::MSG_CMSG_CLOEXEC);
            if n < 0 {
                return Err(io::Error::last_os_error().into());
            }
            let mut h = libc::CMSG_FIRSTHDR(&hdr);
            while !h.is_null() {
                let len = (*h).cmsg_len as usize - libc::CMSG_LEN(0) as usize;
                match ((*h).cmsg_level, (*h).cmsg_type) {
                    (libc::SOL_SOCKET, libc::SCM_RIGHTS) => {
                        for i in 0..len / 4 {
                            let raw = libc::CMSG_DATA(h).cast::<i32>().add(i).read_unaligned();
                            fds.push(OwnedFd::from_raw_fd(raw));
                        }
                    }
                    (libc::SOL_SOCKET, libc::SCM_CREDENTIALS)
                        if len == size_of::<libc::ucred>() && cred.is_none() =>
                    {
                        cred = Some(libc::CMSG_DATA(h).cast::<libc::ucred>().read_unaligned())
                    }
                    _ => unknown = true,
                }
                h = libc::CMSG_NXTHDR(&hdr, h);
            }
            ensure!(
                n == data.len() as isize
                    && hdr.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) == 0,
                "lost or truncated packet"
            );
        }
        ensure!(
            !unknown && fds.len() <= usize::from(allow_fd) && data[33..] == *b"JC1",
            "invalid packet"
        );
        Ok((data, fds.pop(), cred))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Read, os::unix::net::UnixStream};

    fn pair() -> Result<(Channel, Channel)> {
        let mut fds = [-1; 2];
        checked(unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        })?;
        let [a, b] = fds.map(|raw| Channel(unsafe { OwnedFd::from_raw_fd(raw) }));
        let yes = 1i32;
        checked(unsafe {
            libc::setsockopt(
                b.raw(),
                libc::SOL_SOCKET,
                libc::SO_PASSCRED,
                ptr::from_ref(&yes).cast(),
                size_of_val(&yes) as _,
            )
        })?;
        Ok((a.timed(1)?, b.timed(1)?))
    }

    #[test]
    fn one_cloexec_descriptor_and_credentials() -> Result<()> {
        let (a, b) = pair()?;
        a.send(&frame(READY), Some(&a.0))?;
        let (msg, fd, cred) = b.recv(true)?;
        assert_eq!(msg, frame(READY));
        assert_eq!(cred.unwrap().pid, std::process::id() as i32);
        let fd = fd.unwrap();
        assert_ne!(fd.as_raw_fd(), a.raw());
        assert_ne!(
            checked(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) })? & libc::FD_CLOEXEC,
            0
        );
        drop(fd);
        drop(a);
        assert!(b.recv(false).is_err());
        Ok(())
    }

    fn send_fds(socket: &Channel, msg: &[u8], fd: i32, count: u32) -> Result<()> {
        let mut iov = libc::iovec {
            iov_base: msg.as_ptr().cast_mut().cast(),
            iov_len: msg.len(),
        };
        let mut ctrl = [0usize; 128];
        // SAFETY: aligned control storage has room for every borrowed copy.
        unsafe {
            let mut hdr: libc::msghdr = zeroed();
            hdr.msg_iov = &mut iov;
            hdr.msg_iovlen = 1;
            hdr.msg_control = ctrl.as_mut_ptr().cast();
            let len = count * size_of::<i32>() as u32;
            hdr.msg_controllen = libc::CMSG_SPACE(len) as _;
            assert!(hdr.msg_controllen as usize <= size_of_val(&ctrl));
            let h = libc::CMSG_FIRSTHDR(&hdr);
            (*h).cmsg_level = libc::SOL_SOCKET;
            (*h).cmsg_type = libc::SCM_RIGHTS;
            (*h).cmsg_len = libc::CMSG_LEN(len) as _;
            for i in 0..count as usize {
                libc::CMSG_DATA(h).cast::<i32>().add(i).write_unaligned(fd);
            }
            assert_eq!(
                libc::sendmsg(socket.raw(), &hdr, libc::MSG_NOSIGNAL),
                msg.len() as isize
            );
        }
        Ok(())
    }

    #[test]
    fn malformed_or_truncated_packets_close_every_received_descriptor() -> Result<()> {
        let (a, b) = pair()?;
        let mut bad = frame(READY);
        bad[33] = 0;
        let mut long = frame(READY).to_vec();
        long.push(0);
        for (msg, count, allowed) in [
            (&frame(READY)[..], 1, false),
            (&frame(READY)[..], 2, true),
            (&frame(READY)[..], 80, true), // MSG_CTRUNC, including credentials
            (&long[..], 1, true),          // MSG_TRUNC
            (&bad[..], 1, true),
            (&bad[..32], 1, true),
            (&bad[..0], 1, true),
        ] {
            // EOF on this specific socket proves that no sent copy survived;
            // counting /proc/self/fd would race with unrelated test threads.
            let (sender, mut witness) = UnixStream::pair()?;
            witness.set_nonblocking(true)?;
            send_fds(&a, msg, sender.as_raw_fd(), count)?;
            drop(sender);
            assert!(b.recv(allowed).is_err());
            assert_eq!(witness.read(&mut [0])?, 0);
            a.send(&frame(CHECK), None)?;
            assert_eq!(b.recv(false)?.0, frame(CHECK));
        }
        Ok(())
    }

    #[test]
    fn invalid_receipts_and_failed_operations_cannot_confirm_cleanup() -> Result<()> {
        for code in [DENIED, BUSY, FAILED] {
            let (a, b) = pair()?;
            b.send(&frame(code), None)?;
            assert_eq!(a.call(STATUS)?, code);
            assert_eq!(b.recv(false)?.0, frame(STATUS));
        }
        for op in [COMMIT, CHECK, STOP] {
            for code in [READY, FAILED, DENIED, BUSY, CHECK, 0, 255] {
                let (a, b) = pair()?;
                b.send(&frame(code), None)?;
                let mut session = Session::Open(a);
                assert!(
                    match op {
                        CHECK => session.check(),
                        COMMIT => session.commit(),
                        _ => session.stop(),
                    }
                    .is_err()
                );
                assert_eq!(b.recv(false)?.0, frame(op));
                assert!(session.stop().is_err());
                assert!(b.recv(false).is_err());
            }
        }
        let (a, b) = pair()?;
        let mut padded = receipt(CHECK);
        padded[2] = 1;
        b.send(&padded, None)?;
        assert!(a.call(CHECK).is_err());
        b.send(&receipt(STOP), Some(&b.0))?;
        assert!(a.call(STOP).is_err());
        for op in [STATUS, COMMIT, CHECK, STOP] {
            for acknowledged in [STATUS, COMMIT, CHECK, STOP] {
                b.send(&receipt(acknowledged), None)?;
                assert_eq!(a.call(op).ok(), (op == acknowledged).then_some(READY));
            }
        }
        b.send(&receipt(STOP), None)?;
        let mut session = Session::Open(a);
        session.stop()?;
        session.stop()?;
        assert!(session.check().is_err());
        Ok(())
    }
}
