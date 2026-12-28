//! The lifetime stream belongs exclusively to the lease monitor. Slow API
//! requests use other authenticated connections and cannot consume its replies.
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::{
    io::{self, Read, Write},
    time::{Duration, Instant},
};
use uuid::Uuid;

#[cfg(target_os = "macos")]
pub type Stream = std::os::unix::net::UnixStream;
#[cfg(windows)]
pub type Stream = crate::windows::Pipe;

pub const CHANGE_TIMEOUT: Duration = Duration::from_secs(15);
pub const CONFIG_LIMIT: usize = 64 << 20;
pub const API_LIMIT: usize = 128 << 10;
pub const CHUNK: usize = 64 << 10;
const MAGIC: &[u8; 8] = b"JCSVC\0\0\x02";
const INVALID: &str = "Invalid service frame";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Request {
    Probe,
    Start {
        document: Value,
    },
    Receipt {
        id: Uuid,
    },
    /// The client durably knows that it never sent Commit. This only
    /// attests that the service is drained, not a particular OS baseline.
    Drain {
        id: Uuid,
    },
    Reconcile {
        session: Interrupted,
    },
    Api {
        id: Uuid,
        call: Call,
    },
    Reload {
        id: Uuid,
        document: Value,
    },
}

/// A reservation cannot launch anything until the client has durably
/// recorded the service-generated ID and acknowledged it on this stream.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Launch {
    pub id: Uuid,
}

/// Only the identity needed to audit a previous activation. In particular,
/// this record contains no settings that would authorize another launch.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Interrupted {
    pub id: Uuid,
    pub device: String,
    pub ipv6: bool,
    pub dns: bool,
}

impl Interrupted {
    pub fn policy(&self) -> Result<super::Policy> {
        ensure!(
            self.id.get_version_num() == 4
                && self.id.get_variant() == uuid::Variant::RFC4122
                && !self.device.is_empty(),
            INVALID
        );
        let adapter = super::Adapter::settings(
            serde_json::json!({
                "device": self.device, "dns-mode": if self.dns { "hijack" } else { "disabled" }
            }),
            "mips",
        )?;
        Ok(super::Policy {
            adapter,
            ipv6: self.ipv6,
            mixed: 0,
            http: None,
            socks: None,
            lan: false,
            dns: None,
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Call {
    pub method: String,
    pub path: String,
    pub argument: Option<Value>,
    pub timeout_ms: u32,
}

/// Only a fixed diagnostic may cross the service boundary. The caller still
/// needs a separate Stopped receipt to attest process exit and cleanup.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Eq, PartialEq)]
pub enum TcpIssue {
    Listeners,
    Firewall,
}

impl TcpIssue {
    pub fn message(self) -> &'static str {
        match self {
            Self::Listeners => msgid!("Could not verify the TUN TCP listeners."),
            Self::Firewall => msgid!("Could not verify the TUN firewall rule."),
        }
    }
}

impl std::fmt::Display for TcpIssue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub enum Reply {
    Ready,
    Busy,
    Denied,
    NetworkUnavailable,
    Reserved {
        id: Uuid,
    },
    /// Launch failed before a session was established. Any staged files and
    /// process handles have been accounted for under the lifetime lock.
    NotStarted {
        id: Uuid,
    },
    Started {
        id: Uuid,
        pid: u32,
    },
    Rejected,
    TcpNotReady(TcpIssue),
    Committed,
    Checked,
    Stopped {
        clean: bool,
    },
    Drained {
        id: Uuid,
    },
    Reconciled {
        id: Uuid,
    },
    Http(u16),
    Reloaded,
}

#[derive(Serialize, Deserialize, Clone, Copy, Eq, PartialEq)]
pub enum Operation {
    Commit,
    Check,
    Stop,
}

/// Recompute the remaining budget for each partial read/write. An incomplete
/// frame or timeout always closes the connection; we never resynchronize.
pub struct Channel {
    inner: Stream,
    deadline: Instant,
}

impl Channel {
    pub fn new(inner: Stream, timeout: Duration) -> Self {
        Self {
            inner,
            deadline: Instant::now() + timeout,
        }
    }

    pub fn reset(&mut self, timeout: Duration) {
        self.deadline = Instant::now() + timeout;
    }

    /// Commit is strictly request/reply. EOF or another frame before the
    /// acknowledgement revokes the lease. Never consume the next frame here.
    pub fn awaiting_reply(&self) -> bool {
        #[cfg(windows)]
        {
            self.inner.awaiting_reply()
        }
        #[cfg(target_os = "macos")]
        {
            use std::os::fd::AsRawFd;
            let mut fd = libc::pollfd {
                fd: self.inner.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: the live socket is borrowed for one nonblocking poll.
            unsafe { libc::poll(&mut fd, 1, 0) == 0 }
        }
    }

    fn remaining(&self) -> io::Result<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| io::ErrorKind::TimedOut.into())
    }

    pub fn reply(&mut self) -> Result<Reply> {
        read(self, 1024)
    }

    pub fn respond(&mut self, reply: Reply) -> Result<()> {
        write(self, &reply, 1024)
    }
}

impl Read for Channel {
    #[cfg(windows)]
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf, self.remaining()?)
    }
    #[cfg(target_os = "macos")]
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        use std::os::fd::AsRawFd;
        if buf.is_empty() {
            return Ok(0);
        }
        // Darwin can reject SO_RCVTIMEO after peer shutdown even while
        // the last reply is waiting in the socket buffer. Drain it using
        // poll + nonblocking recv, preserving one absolute frame deadline.
        let fd = self.inner.as_raw_fd();
        loop {
            let ms = self.remaining()?.as_millis().clamp(1, i32::MAX as u128) as i32;
            let mut p = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: the borrowed stream is live for both calls and the
            // output buffer is writable for exactly the specified length.
            unsafe {
                match libc::poll(&mut p, 1, ms) {
                    0 => continue,
                    n if n > 0 => {
                        let n =
                            libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), libc::MSG_DONTWAIT);
                        if n >= 0 {
                            return Ok(n as usize);
                        }
                    }
                    _ => {}
                }
            }
            let error = io::Error::last_os_error();
            if !matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) {
                return Err(error);
            }
        }
    }
}
impl Write for Channel {
    #[cfg(windows)]
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf, self.remaining()?)
    }
    #[cfg(target_os = "macos")]
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.set_write_timeout(Some(self.remaining()?))?;
        self.inner.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub fn write(out: &mut impl Write, value: &impl Serialize, limit: usize) -> Result<()> {
    write_frame(out, &encode(value, limit)?)
}

pub(super) fn encode(value: &impl Serialize, limit: usize) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value).ok().context(INVALID)?;
    ensure!(!bytes.is_empty() && bytes.len() <= limit, INVALID);
    Ok(bytes)
}

pub(super) fn write_frame(out: &mut impl Write, bytes: &[u8]) -> Result<()> {
    out.write_all(MAGIC)?;
    out.write_all(&u32::try_from(bytes.len())?.to_be_bytes())?;
    out.write_all(bytes)?;
    Ok(())
}

pub fn read<T: DeserializeOwned>(input: &mut impl Read, limit: usize) -> Result<T> {
    let mut header = [0; 12];
    input.read_exact(&mut header)?;
    ensure!(header.starts_with(MAGIC), INVALID);
    let size = u32::from_be_bytes(header[8..].try_into()?) as usize;
    ensure!((1..=limit).contains(&size), INVALID);
    // Never allocate the advertised size upfront for a partial request.
    let mut bytes = Vec::with_capacity(size.min(CHUNK));
    input.take(size as u64).read_to_end(&mut bytes)?;
    ensure!(bytes.len() == size, INVALID);
    serde_json::from_slice(&bytes).ok().context(INVALID)
}

/// EOF before the terminal frame is an error even when preceding JSON would
/// parse. Large rule tables stream through the service without being copied
/// into either process as a single JSON buffer.
pub struct Body<T> {
    input: T,
    remaining: usize,
    done: bool,
}
impl<T: Read> Body<T> {
    pub fn new(input: T) -> Self {
        Self {
            input,
            remaining: 0,
            done: false,
        }
    }
}
impl<T: Read> Read for Body<T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.done || buf.is_empty() {
            return Ok(0);
        }
        if self.remaining == 0 {
            let mut length = [0; 4];
            self.input.read_exact(&mut length)?;
            self.remaining = u32::from_be_bytes(length) as usize;
            if self.remaining == 0 {
                self.done = true;
                return Ok(0);
            }
            if self.remaining > CHUNK {
                return Err(io::ErrorKind::InvalidData.into());
            }
        }
        let len = self.remaining.min(buf.len());
        let count = self.input.read(&mut buf[..len])?;
        if count == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.remaining -= count;
        Ok(count)
    }
}

pub fn stream(input: &mut impl Read, output: &mut impl Write) -> io::Result<()> {
    let mut bytes = vec![0; CHUNK];
    loop {
        let count = input.read(&mut bytes)?;
        output.write_all(&(count as u32).to_be_bytes())?;
        if count == 0 {
            return Ok(());
        }
        output.write_all(&bytes[..count])?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn final_receipt_is_still_readable_after_immediate_peer_close() -> Result<()> {
        for clean in [true, false] {
            let (a, b) = Stream::pair()?;
            let reply = Reply::Stopped { clean };
            Channel::new(a, Duration::from_secs(1)).respond(reply)?;
            let mut client = Channel::new(b, Duration::from_secs(1));
            assert_eq!(client.reply()?, reply);
            assert!(client.reply().is_err());
        }
        Ok(())
    }
    #[test]
    fn truncated_or_foreign_frames_never_acknowledge_a_stop() -> Result<()> {
        let mut bytes = Vec::new();
        let receipt = Reply::Stopped { clean: true };
        write(&mut bytes, &receipt, 1024)?;
        for len in 0..bytes.len() {
            assert!(read::<Reply>(&mut &bytes[..len], 1024).is_err());
        }
        assert_eq!(read::<Reply>(&mut &bytes[..], 1024)?, receipt);
        assert!(read::<Reply>(&mut &bytes[..], 1).is_err());
        bytes[7] ^= 1;
        assert!(read::<Reply>(&mut &bytes[..], 1024).is_err());
        Ok(())
    }
    #[test]
    fn streaming_requires_an_explicit_terminator() -> Result<()> {
        let original = vec![1; 3 * CHUNK + 5];
        let mut bytes = Vec::new();
        stream(&mut original.as_slice(), &mut bytes)?;
        let mut actual = Vec::new();
        Body::new(bytes.as_slice()).read_to_end(&mut actual)?;
        assert_eq!(actual, original);
        for cut in [1, 4, 5, CHUNK] {
            assert!(
                Body::new(&bytes[..bytes.len() - cut])
                    .read_to_end(&mut Vec::new())
                    .is_err()
            );
        }
        Ok(())
    }
}
