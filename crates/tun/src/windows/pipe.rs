//! Local, byte-mode pipes. Neither the application nor the service passes a
//! caller token to a pipe server with impersonation or delegation rights.
use super::{
    INVALID,
    identity::{Desktop, Local},
    wide,
};
use anyhow::{Result, ensure};
use std::{
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    path::Path,
    ptr::{null, null_mut},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, GetLastError,
        HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
    },
    Storage::FileSystem::{
        CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FILE_READ_ATTRIBUTES,
        FILE_READ_DATA, FILE_WRITE_DATA, OPEN_EXISTING, PIPE_ACCESS_DUPLEX, ReadFile,
        SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT, SYNCHRONIZE, WriteFile,
    },
    System::{
        IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED},
        Pipes::{
            ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId,
            GetNamedPipeClientSessionId, GetNamedPipeServerProcessId, PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES, PeekNamedPipe, WaitNamedPipeW,
        },
        Threading::{CreateEventW, WaitForMultipleObjects},
    },
};

pub(super) const NAME: &str = r"\\.\pipe\app.justus.JetClash.tun.v2";
// CreateFileW also needs attribute reads when opening the client endpoint.
// GENERIC_WRITE would grant FILE_CREATE_PIPE_INSTANCE (0x4) to the client.
const ACCESS: u32 = FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
const SIZE: u32 = 64 << 10;

fn millis(timeout: Duration) -> u32 {
    timeout.as_millis().clamp(1, u128::from(u32::MAX - 1)) as u32
}

pub struct Pipe {
    file: OwnedHandle,
    event: OwnedHandle,
    // Keep the authenticated PID reserved until the connection is closed.
    peer: Option<Desktop>,
}

impl Pipe {
    fn new(file: OwnedHandle) -> io::Result<Self> {
        // SAFETY: a private, non-inheritable, manual-reset completion event.
        let event = unsafe { CreateEventW(null(), 1, 0, null()) };
        if event.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            file,
            event: unsafe { OwnedHandle::from_raw_handle(event) },
            peer: None,
        })
    }

    pub fn connect(path: &Path, pid: u32, timeout: Duration) -> io::Result<Self> {
        let name = wide(path);
        let until = Instant::now() + timeout;
        loop {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            // SAFETY: the local pipe name is terminated. The file cannot be
            // inherited and SQOS is applied before authenticating the peer.
            unsafe {
                let raw = CreateFileW(
                    name.as_ptr(),
                    ACCESS,
                    0,
                    null(),
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                    null_mut(),
                );
                if raw != INVALID_HANDLE_VALUE {
                    let file = OwnedHandle::from_raw_handle(raw);
                    let mut server = 0;
                    if pid <= 4
                        || GetNamedPipeServerProcessId(raw, &mut server) == 0
                        || server != pid
                    {
                        return Err(io::ErrorKind::PermissionDenied.into());
                    }
                    return Self::new(file);
                }
                if GetLastError() != ERROR_PIPE_BUSY
                    || WaitNamedPipeW(name.as_ptr(), millis(left)) == 0
                {
                    return Err(io::Error::last_os_error());
                }
            }
        }
    }

    fn transfer(
        &mut self,
        timeout: Duration,
        stop: Option<&OwnedHandle>,
        start: impl FnOnce(HANDLE, *mut OVERLAPPED) -> i32,
    ) -> io::Result<usize> {
        let file = self.file.as_raw_handle();
        let mut op = OVERLAPPED {
            hEvent: self.event.as_raw_handle(),
            ..Default::default()
        };
        let mut bytes = 0;
        // SAFETY: exactly one operation borrows the pipe, event and caller's
        // buffer. On every pending exit path wait for completion, including
        // when cancellation races a successful final read or write.
        unsafe {
            if start(file, &raw mut op) == 0 {
                let code = GetLastError();
                if code == ERROR_PIPE_CONNECTED && stop.is_some() {
                    return Ok(0);
                }
                if code != ERROR_IO_PENDING {
                    return Err(io::Error::from_raw_os_error(code as i32));
                }
                let events = [
                    op.hEvent,
                    stop.map_or(null_mut(), AsRawHandle::as_raw_handle),
                ];
                let waited = WaitForMultipleObjects(
                    1 + u32::from(stop.is_some()),
                    events.as_ptr(),
                    0,
                    millis(timeout),
                );
                if waited != WAIT_OBJECT_0 {
                    let error = match waited {
                        WAIT_TIMEOUT => io::ErrorKind::TimedOut.into(),
                        n if n == WAIT_OBJECT_0 + 1 => io::ErrorKind::Interrupted.into(),
                        _ => io::Error::last_os_error(),
                    };
                    CancelIoEx(file, &op);
                    GetOverlappedResult(file, &op, &mut bytes, 1);
                    return Err(error);
                }
            }
            if GetOverlappedResult(file, &op, &mut bytes, 1) == 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(bytes as usize)
    }

    pub(crate) fn read(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let len = buf.len().min(SIZE as usize) as u32;
        // SAFETY: transfer keeps the exclusive buffer borrow through completion.
        match self.transfer(timeout, None, |file, op| unsafe {
            ReadFile(file, buf.as_mut_ptr(), len, null_mut(), op)
        }) {
            Err(e) if e.raw_os_error() == Some(ERROR_BROKEN_PIPE as i32) => Ok(0),
            result => result,
        }
    }

    pub(crate) fn write(&mut self, buf: &[u8], timeout: Duration) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let len = buf.len().min(SIZE as usize) as u32;
        // SAFETY: the input is borrowed for the entire transfer.
        self.transfer(timeout, None, |file, op| unsafe {
            WriteFile(file, buf.as_ptr(), len, null_mut(), op)
        })
    }

    pub(crate) fn awaiting_reply(&self) -> bool {
        let mut available = 0;
        // SAFETY: the overlapped pipe is live, no read is outstanding and
        // only the available-byte count is requested.
        unsafe {
            PeekNamedPipe(
                self.file.as_raw_handle(),
                null_mut(),
                0,
                null_mut(),
                &mut available,
                null_mut(),
            ) != 0
                && available == 0
        }
    }

    pub fn peer(&self) -> Option<&Desktop> {
        self.peer.as_ref()
    }

    fn authenticate(&mut self, owner: &str) -> Result<()> {
        let (mut pid, mut session) = (0, 0);
        let pipe = self.file.as_raw_handle();
        // SAFETY: these queries describe this instance's connected client.
        unsafe {
            ensure!(
                GetNamedPipeClientProcessId(pipe, &mut pid) != 0
                    && GetNamedPipeClientSessionId(pipe, &mut session) != 0,
                INVALID
            );
        }
        let peer = Desktop::open(pid)?;
        ensure!(
            peer.session == session && peer.owner == owner && peer.alive(),
            INVALID
        );
        self.peer = Some(peer);
        Ok(())
    }

    fn accept(&mut self, stop: &OwnedHandle, timeout: Duration) -> io::Result<()> {
        // SAFETY: transfer owns the OVERLAPPED record until completion.
        self.transfer(timeout, Some(stop), |file, op| unsafe {
            ConnectNamedPipe(file, op)
        })
        .map(|_| ())
    }
}

fn server(name: &str, owner: &str, first: bool) -> Result<Pipe> {
    let sd = Local::descriptor(&format!(
        "O:SYG:SYD:P(A;;GA;;;SY)(A;;0x{ACCESS:x};;;{owner})"
    ))?;
    create(name, &sd, first)
}

fn create(name: &str, sd: &Local, first: bool) -> Result<Pipe> {
    let access = PIPE_ACCESS_DUPLEX
        | FILE_FLAG_OVERLAPPED
        | if first {
            FILE_FLAG_FIRST_PIPE_INSTANCE
        } else {
            0
        };
    // SAFETY: a protected descriptor with no grant to other users, supplied
    // at create time. Reject remote clients in the kernel.
    let handle = unsafe {
        CreateNamedPipeW(
            wide(name).as_ptr(),
            access,
            PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            SIZE,
            SIZE,
            1000,
            &sd.attributes(),
        )
    };
    ensure!(handle != INVALID_HANDLE_VALUE, INVALID);
    Ok(Pipe::new(unsafe { OwnedHandle::from_raw_handle(handle) })?)
}

pub struct Listener {
    next: Pipe,
    owner: String,
}
impl Listener {
    pub fn new(install: &super::Installation) -> Result<Self> {
        Ok(Self {
            next: server(NAME, &install.owner, true)?,
            owner: install.owner.clone(),
        })
    }

    pub fn accept(&mut self, stop: &OwnedHandle) -> Result<Option<Pipe>> {
        let result = self.next.accept(stop, Duration::from_secs(3600));
        if let Err(error) = &result
            && error.kind() == io::ErrorKind::Interrupted
        {
            return Ok(None);
        }
        // Publish the next instance while the old handle is still live. No
        // untrusted process can win a gap between two server instances.
        let mut pipe = std::mem::replace(&mut self.next, server(NAME, &self.owner, false)?);
        if result.is_err() || pipe.authenticate(&self.owner).is_err() {
            return Ok(None);
        }
        Ok(Some(pipe))
    }
}

/// A fresh, local-only control pipe for the disposable VM's two test
/// processes. It cannot accept any service requests or issue a grant.
#[cfg(test)]
pub(super) fn test_client(
    owner: &str,
    spawn: impl FnOnce(&str) -> Result<(OwnedHandle, u32)>,
) -> Result<(Pipe, OwnedHandle, u32)> {
    let name = format!(r"\\.\pipe\JetClash-test-{}", uuid::Uuid::new_v4().simple());
    let sd = Local::descriptor(&format!(
        "D:P(A;;GA;;;BA)(A;;0x{ACCESS:x};;;{owner})S:(ML;;NW;;;ME)"
    ))?;
    let mut channel = create(&name, &sd, true)?;
    let (process, pid) = spawn(&name)?;
    if let Err(e) = channel.accept(&process, Duration::from_secs(15)) {
        let mut code = 0;
        // SAFETY: only query the retained test child's exit status.
        unsafe {
            windows_sys::Win32::System::Threading::GetExitCodeProcess(
                process.as_raw_handle(),
                &mut code,
            );
        }
        anyhow::bail!("Test client failed to connect, exit {code:#x}: {e}");
    }
    let mut actual = 0;
    // SAFETY: the launched process and pipe handles are both retained.
    ensure!(
        unsafe { GetNamedPipeClientProcessId(channel.file.as_raw_handle(), &mut actual) } != 0
            && actual == pid
    );
    Ok((channel, process, pid))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{path::PathBuf, thread};
    use windows_sys::Win32::{
        Storage::FileSystem::FILE_CREATE_PIPE_INSTANCE, System::Threading::SetEvent,
    };

    const IO: Duration = Duration::from_secs(3);

    // A random, local-only instance owned by this test account. Never bind
    // the installed service name or require a service token, UAC or SCM.
    fn fixture() -> Result<(PathBuf, Pipe, OwnedHandle)> {
        let name = format!(r"\\.\pipe\JetClash-test-{}", uuid::Uuid::new_v4().simple());
        let owner = super::super::identity::test_account()?;
        let sd = Local::descriptor(&format!("D:P(A;;0x{ACCESS:x};;;{owner})"))?;
        let server = create(&name, &sd, true)?;
        // SAFETY: a fresh unnamed event, owned only by this fixture.
        let stop = unsafe { CreateEventW(null(), 1, 0, null()) };
        ensure!(!stop.is_null(), INVALID);
        Ok((name.into(), server, unsafe {
            OwnedHandle::from_raw_handle(stop)
        }))
    }

    impl Pipe {
        pub(crate) fn pair() -> Result<(Self, Self)> {
            let (name, mut server, stop) = fixture()?;
            // Connect before the overlapped accept to exercise the Windows
            // ERROR_PIPE_CONNECTED path as well as ordinary byte transfers.
            let client = Self::connect(&name, std::process::id(), IO)?;
            server.accept(&stop, IO)?;
            Ok((server, client))
        }
    }

    #[test]
    fn unique_local_pipe_requires_the_expected_server_and_disallows_a_second_first_instance()
    -> Result<()> {
        assert_eq!(ACCESS & FILE_CREATE_PIPE_INSTANCE, 0);
        let (name, _server, _stop) = fixture()?;
        let sd = Local::descriptor(&format!(
            "D:P(A;;GA;;;{})",
            super::super::identity::test_account()?
        ))?;
        assert!(create(name.to_str().unwrap(), &sd, true).is_err());
        let wrong = std::process::id().wrapping_add(1);
        assert_eq!(
            Pipe::connect(&name, wrong, IO).err().unwrap().kind(),
            io::ErrorKind::PermissionDenied
        );
        Ok(())
    }

    #[test]
    fn stalled_io_can_be_cancelled_without_leaking_a_pending_operation() -> Result<()> {
        let (_name, mut server, stop) = fixture()?;
        // SAFETY: the test holds a live manual-reset event.
        ensure!(unsafe { SetEvent(stop.as_raw_handle()) } != 0, INVALID);
        assert_eq!(
            server.accept(&stop, IO).unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
        let (mut a, mut b) = Pipe::pair()?;
        assert_eq!(
            a.read(&mut [0], Duration::from_millis(30))
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(b.write(&[42], IO)?, 1);
        let mut byte = [0];
        assert_eq!(a.read(&mut byte, IO)?, 1);
        assert_eq!(byte, [42]);
        drop(b);
        assert_eq!(a.read(&mut [0], IO)?, 0);
        Ok(())
    }

    #[test]
    fn multi_chunk_frames_survive_an_overlapped_accept_and_disconnect() -> Result<()> {
        use crate::hosted::wire::{CHUNK, Channel, read, write};
        let (name, mut server, stop) = fixture()?;
        let task = thread::spawn(move || -> Result<()> {
            server.accept(&stop, IO)?;
            let mut ch = Channel::new(server, IO);
            let data: String = read(&mut ch, 4 * CHUNK)?;
            ensure!(data == "x".repeat(3 * CHUNK + 5), INVALID);
            write(&mut ch, &data, 4 * CHUNK)
        });
        let mut ch = Channel::new(Pipe::connect(&name, std::process::id(), IO)?, IO);
        let data = "x".repeat(3 * CHUNK + 5);
        write(&mut ch, &data, 4 * CHUNK)?;
        assert_eq!(read::<String>(&mut ch, 4 * CHUNK)?, data);
        task.join().unwrap()?;
        Ok(())
    }
}
