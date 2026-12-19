//! Second launches hand off review requests to the process holding `app.lock`.
//! Only the rendezvous record touches disk. Never log arguments or wire data.
use anyhow::{Context, Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use std::{
    env,
    ffi::OsString,
    fs,
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use url::Url;
use uuid::Uuid;

const RECORD: &str = ".launch";
const MAX_ITEM: usize = 64 * 1024;
const MAX_FRAME: usize = 256 * 1024;
const MAX_BATCH: usize = 32;
const MAX_QUEUE: usize = 128;
const HANDOFF: Duration = Duration::from_secs(3);
const SESSION: Duration = Duration::from_millis(750);
static QUEUE: Mutex<Vec<Request>> = Mutex::new(Vec::new());

#[derive(Clone, Serialize, Deserialize)]
pub enum Request {
    Show,
    Link(String),
    File(PathBuf),
}

fn valid_link(raw: &str) -> bool {
    raw.len() <= MAX_ITEM
        && !raw.chars().any(char::is_control)
        && raw.split_once("://").is_some_and(|(scheme, rest)| {
            !rest.trim().is_empty()
                && ["clash", "clash-verge", "jetclash"]
                    .iter()
                    .any(|allowed| scheme.eq_ignore_ascii_case(allowed))
        })
        && Url::parse(raw).is_ok()
}

// Deliberately lexical: the bridge never opens or resolves a supplied file.
fn valid_file(path: &Path) -> bool {
    let Some(raw) = path.to_str() else {
        return false;
    };
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        if !matches!(path.components().next(), Some(Component::Prefix(p)) if matches!(p.kind(),Prefix::Disk(_)))
            || raw.get(2..).is_none_or(|tail| tail.contains(':'))
        {
            return false;
        }
    }
    path.is_absolute()
        && raw.len() <= MAX_ITEM
        && !raw.starts_with("//")
        && !raw.chars().any(char::is_control)
        && path.extension().is_some_and(|ext| {
            ["yaml", "yml", "txt"]
                .iter()
                .any(|s| ext.eq_ignore_ascii_case(s))
        })
}

fn parse(raw: &str, allow_path: bool) -> Option<Request> {
    if raw.is_empty() || raw.len() > MAX_ITEM || raw.chars().any(char::is_control) {
        return None;
    }
    if valid_link(raw) {
        return Some(Request::Link(raw.to_owned()));
    }
    let path = if raw
        .get(..7)
        .is_some_and(|v| v.eq_ignore_ascii_case("file://"))
    {
        let url = Url::parse(raw).ok()?;
        if raw[7..].starts_with("//")
            || url.host().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || url.path().starts_with("//")
            || raw.contains('\\')
        {
            return None;
        }
        url.to_file_path().ok()?
    } else {
        if !allow_path
            || raw.starts_with(['-', '\\'])
            || raw.starts_with("//")
            || raw.contains("://")
            || (!Path::new(raw).is_absolute() && raw.contains(':'))
        {
            return None;
        }
        std::path::absolute(raw).ok()?
    };
    valid_file(&path).then_some(Request::File(path))
}

fn collect(args: impl Iterator<Item = OsString>) -> Result<Vec<Request>> {
    let mut requests = Vec::new();
    for arg in args {
        ensure!(requests.len() < MAX_BATCH, "Too many launch arguments");
        let raw = arg
            .to_str()
            .context("Expected a Unicode link or profile path")?;
        // Legacy Finder launch argument, unrelated to import requests.
        if cfg!(target_os = "macos") && raw.starts_with("-psn_") {
            continue;
        }
        requests.push(parse(raw, true).context("Expected a JetClash link or local profile path")?);
    }
    Ok(requests)
}

pub fn arguments() -> Result<Vec<Request>> {
    collect(env::args_os().skip(1))
}

fn validate(batch: &[Request]) -> Result<()> {
    ensure!(
        batch.len() <= MAX_BATCH
            && batch.iter().all(|r| match r {
                Request::Show => true,
                Request::Link(s) => valid_link(s),
                Request::File(p) => valid_file(p),
            }),
        "Invalid launch request"
    );
    Ok(())
}

fn enqueue(batch: Vec<Request>) -> Result<()> {
    validate(&batch)?;
    let mut queue = QUEUE
        .lock()
        .map_err(|_| anyhow!("Launch queue unavailable"))?;
    ensure!(queue.len() + batch.len() < MAX_QUEUE, "Launch queue full");
    queue.push(Request::Show);
    queue.extend(batch.into_iter().filter(|r| !matches!(r, Request::Show)));
    Ok(())
}

/// GPUI `Application::on_open_urls` callback. Native events must be URLs.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn opened(urls: Vec<String>) {
    let batch: Vec<_> = urls
        .iter()
        .take(MAX_BATCH)
        .filter_map(|s| parse(s, false))
        .collect();
    if !batch.is_empty() {
        let _ = enqueue(batch);
    }
}

pub fn take() -> Vec<Request> {
    std::mem::take(&mut *QUEUE.lock().unwrap_or_else(|e| e.into_inner()))
}

// Each side proves knowledge of a *different* random capability. A listener
// reusing a stale port sees only the obsolete client token, never an import.
#[derive(Clone, Copy, Serialize, Deserialize)]
struct Endpoint {
    port: u16,
    client: Uuid,
    server: Uuid,
}

fn check_root(root: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(root)?;
    ensure!(meta.is_dir(), "Unsafe launch directory");
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid takes no arguments and has no preconditions.
        ensure!(
            meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o022 == 0,
            "Launch directory must be owned by the current user and not writable by others"
        );
    }
    Ok(())
}

impl Endpoint {
    fn publish(&self, root: &Path) -> Result<()> {
        let mut file = tempfile::NamedTempFile::new_in(root)?;
        let bytes = serde_json::to_vec(self)?;
        #[cfg(windows)]
        let bytes = windows::protect(&bytes, true)?;
        file.write_all(&bytes)?;
        file.persist(root.join(RECORD)).map_err(|e| e.error)?;
        Ok(())
    }

    fn load(root: &Path) -> Result<Self> {
        let path = root.join(RECORD);
        ensure!(
            fs::symlink_metadata(&path)?.is_file(),
            "Invalid launch record"
        );
        let file = fs::File::open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let meta = file.metadata()?;
            // SAFETY: geteuid has no preconditions.
            ensure!(
                meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o077 == 0,
                "Insecure launch record"
            );
        }
        let mut bytes = Vec::new();
        file.take(4097).read_to_end(&mut bytes)?;
        ensure!(bytes.len() <= 4096, "Oversized launch record");
        #[cfg(windows)]
        let bytes = windows::protect(&bytes, false)?;
        serde_json::from_slice(&bytes).map_err(|_| anyhow!("Invalid launch record"))
    }
}

// Portable installations may be in a shared directory. Bind the record to
// the interactive Windows user even if the file inherits a permissive ACL.
#[cfg(windows)]
mod windows {
    use super::*;
    use std::ptr::null_mut;
    #[repr(C)]
    struct Blob {
        size: u32,
        data: *mut u8,
    }
    #[link(name = "crypt32")]
    unsafe extern "system" {
        fn CryptProtectData(
            input: *const Blob,
            description: *const u16,
            entropy: *const Blob,
            reserved: *mut (),
            prompt: *mut (),
            flags: u32,
            output: *mut Blob,
        ) -> i32;
        fn CryptUnprotectData(
            input: *const Blob,
            description: *mut *mut u16,
            entropy: *const Blob,
            reserved: *mut (),
            prompt: *mut (),
            flags: u32,
            output: *mut Blob,
        ) -> i32;
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LocalFree(ptr: *mut u8) -> *mut u8;
    }

    pub(super) fn protect(bytes: &[u8], seal: bool) -> Result<Vec<u8>> {
        let input = Blob {
            size: bytes.len().try_into()?,
            data: bytes.as_ptr().cast_mut(),
        };
        let mut output = Blob {
            size: 0,
            data: null_mut(),
        };
        // SAFETY: input stays live for the synchronous DPAPI call, optional
        // parameters are NULL. UI is forbidden; no machine-wide protection.
        let ok = unsafe {
            if seal {
                CryptProtectData(
                    &input,
                    null_mut(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                    1,
                    &mut output,
                )
            } else {
                CryptUnprotectData(
                    &input,
                    null_mut(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                    1,
                    &mut output,
                )
            }
        };
        ensure!(
            ok != 0 && !output.data.is_null(),
            "Launch record protection failed"
        );
        // SAFETY: successful DPAPI calls return a LocalAlloc-owned byte slice.
        unsafe {
            let result = std::slice::from_raw_parts(output.data, output.size as usize).to_vec();
            LocalFree(output.data);
            Ok(result)
        }
    }
}

struct Session {
    socket: TcpStream,
    deadline: Instant,
}

impl Session {
    fn new(socket: TcpStream, deadline: Instant) -> Result<Self> {
        socket.set_nonblocking(false)?;
        socket.set_nodelay(true)?;
        Ok(Self { socket, deadline })
    }
    fn remaining(&self) -> Result<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .context("Launch handoff timed out")
    }
    fn read(&mut self, mut buf: &mut [u8]) -> Result<()> {
        while !buf.is_empty() {
            self.socket.set_read_timeout(Some(self.remaining()?))?;
            let n = self.socket.read(buf)?;
            ensure!(n != 0, "Incomplete launch request");
            buf = &mut buf[n..];
        }
        Ok(())
    }
    fn send(&mut self, mut buf: &[u8]) -> Result<()> {
        while !buf.is_empty() {
            self.socket.set_write_timeout(Some(self.remaining()?))?;
            let n = self.socket.write(buf)?;
            ensure!(n != 0, "Incomplete launch request");
            buf = &buf[n..];
        }
        Ok(())
    }
    fn verify(&mut self, expected: Uuid) -> Result<()> {
        let mut bytes = [0; 16];
        self.read(&mut bytes)?;
        ensure!(
            &bytes == expected.as_bytes(),
            "Launch authentication failed"
        );
        Ok(())
    }
    fn serve(mut self, endpoint: &Endpoint) -> Result<()> {
        self.verify(endpoint.client)?;
        self.send(endpoint.server.as_bytes())?;
        let mut length = [0; 4];
        self.read(&mut length)?;
        let length = u32::from_be_bytes(length) as usize;
        ensure!((1..=MAX_FRAME).contains(&length), "Invalid launch frame");
        let mut buf = vec![0; length];
        self.read(&mut buf)?;
        let batch = serde_json::from_slice(&buf).map_err(|_| anyhow!("Invalid launch frame"))?;
        enqueue(batch)?;
        self.send(&[1])
    }
}

fn connect(root: &Path, deadline: Instant) -> Result<Session> {
    let endpoint = Endpoint::load(root)?;
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, endpoint.port));
    let socket = TcpStream::connect_timeout(
        &addr,
        deadline
            .checked_duration_since(Instant::now())
            .context("Launch timeout")?,
    )?;
    let mut session = Session::new(socket, deadline)?;
    session.send(endpoint.client.as_bytes())?;
    session.verify(endpoint.server)?;
    Ok(session)
}

/// Call only on `TryLockError::WouldBlock`. Retry startup races before
/// transmitting the batch; a lost acknowledgement must not duplicate it.
pub fn forward(root: &Path, initial: &[Request]) -> Result<()> {
    check_root(root)?;
    validate(initial)?;
    let frame = serde_json::to_vec(initial).map_err(|_| anyhow!("Invalid launch request"))?;
    ensure!(frame.len() <= MAX_FRAME, "Launch request too large");
    let deadline = Instant::now() + HANDOFF;
    let mut session = loop {
        ensure!(
            Instant::now() < deadline,
            "Existing JetClash instance unavailable"
        );
        if let Ok(session) = connect(root, deadline.min(Instant::now() + SESSION)) {
            break session;
        }
        thread::sleep(Duration::from_millis(40));
    };
    session.send(&(frame.len() as u32).to_be_bytes())?;
    session.send(&frame)?;
    let mut ack = [0];
    session.read(&mut ack)?;
    ensure!(ack == [1], "Launch request declined");
    Ok(())
}

pub struct Server {
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
    root: PathBuf,
    token: Uuid,
}

impl Server {
    /// Bind only after acquiring the Store lock. Drop before releasing it.
    pub fn bind(root: &Path) -> Result<Self> {
        check_root(root)?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        listener.set_nonblocking(true)?;
        let endpoint = Endpoint {
            port: listener.local_addr()?.port(),
            client: Uuid::new_v4(),
            server: Uuid::new_v4(),
        };
        let token = endpoint.server;
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = stop.clone();
        let worker = thread::Builder::new()
            .name("launch".into())
            .spawn(move || {
                while !stopping.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, addr)) if addr.ip().is_loopback() => {
                            let _ = Session::new(stream, Instant::now() + SESSION)
                                .and_then(|s| s.serve(&endpoint));
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        _ => thread::park_timeout(Duration::from_millis(40)),
                    }
                }
            })?;
        let server = Self {
            stop,
            worker: Some(worker),
            root: root.into(),
            token,
        };
        endpoint.publish(root)?;
        Ok(server)
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            worker.thread().unpark();
            let _ = worker.join();
        }
        if Endpoint::load(&self.root).is_ok_and(|ep| ep.server == self.token) {
            let _ = fs::remove_file(self.root.join(RECORD));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Only tests using the process-wide GPUI queue take this lock.
    static SERIAL: Mutex<()> = Mutex::new(());

    #[test]
    fn only_explicit_local_paths_and_app_schemes() {
        assert!(collect(std::iter::empty()).unwrap().is_empty());
        let args = [
            "clash://install-config?url=https%3A%2F%2Fexample.invalid",
            "clash-verge://install-config?url=x",
            "jetclash://import",
            "relative.YML",
        ];
        let initial = collect(args.into_iter().map(OsString::from)).unwrap();
        assert!(
            matches!(&initial[..],[Request::Link(_),Request::Link(_),Request::Link(_),Request::File(p)] if p.is_absolute())
        );
        for (i, bad) in [
            "--option",
            "https://example.invalid/x.yaml",
            "javascript:x.yml",
            "file://remote/x.yaml",
            "file:////remote/x.yaml",
            "file:///tmp/x.yml#junk",
            "file:///tmp/x.yml?q",
            "file:///tmp/%00.yml",
            "clash:invalid",
            "jetclash://",
            "\\\\remote\\x.yaml",
            "//remote/x.yml",
            "x.exe",
            "demo.yml\n",
        ]
        .into_iter()
        .enumerate()
        {
            assert!(
                collect([OsString::from(bad)].into_iter()).is_err(),
                "case {i}"
            );
        }
        assert!(collect(std::iter::repeat_n(OsString::from("a.yaml"), MAX_BATCH + 1)).is_err());
        assert!(parse(&format!("clash://{}", "a".repeat(MAX_ITEM)), true).is_none());
    }

    #[test]
    fn gpui_urls_are_queued_without_file_access() {
        let _lock = SERIAL.lock().unwrap();
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("Test Profile.yaml");
        let handler: fn(Vec<String>) = opened;
        handler(vec![
            "ignored.yml".into(),
            "https://example.invalid".into(),
            Url::from_file_path(&path).unwrap().into(),
            "jetclash://import".into(),
        ]);
        assert!(
            matches!(take().as_slice(),[Request::Show,Request::File(p),Request::Link(_)] if p==&path)
        );
        assert!(!path.exists());
        assert!(take().is_empty());
    }

    #[test]
    fn secondary_launch_and_shutdown() {
        let _lock = SERIAL.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let server = Server::bind(root).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(fs::metadata(root.join(RECORD)).unwrap().mode() & 0o077, 0);
        }
        forward(root, &[]).unwrap();
        let file = root.join("profile.yaml");
        let link = "clash://install-config?url=https%3A%2F%2Fexample.invalid";
        forward(
            root,
            &[Request::Link(link.into()), Request::File(file.clone())],
        )
        .unwrap();
        assert!(
            matches!(take().as_slice(),[Request::Show,Request::Show,Request::Link(s),Request::File(p)] if s==link && p==&file)
        );
        assert!(forward(root, &[Request::File(PathBuf::from("relative.yaml"))]).is_err());
        assert!(forward(root, &[Request::Link("https://example.invalid".into())]).is_err());
        assert!(take().is_empty());
        drop(server);
        assert!(!root.join(RECORD).exists());
        assert!(!file.exists());
    }

    #[test]
    fn stale_listener_receives_no_payload_or_server_proof() {
        let dir = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let ep = Endpoint {
            port: listener.local_addr().unwrap().port(),
            client: Uuid::new_v4(),
            server: Uuid::new_v4(),
        };
        ep.publish(dir.path()).unwrap();
        let fake = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut client = [0; 16];
            stream.read_exact(&mut client).unwrap();
            assert_eq!(&client, ep.client.as_bytes());
            stream.write_all(&client).unwrap(); // reflection must fail
            let mut buf = Vec::new();
            stream.read_to_end(&mut buf).unwrap();
            assert!(buf.is_empty());
        });
        assert!(connect(dir.path(), Instant::now() + SESSION).is_err());
        fake.join().unwrap();
    }

    #[test]
    fn reject_unknown_client_and_oversized_frame() {
        let _lock = SERIAL.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let _server = Server::bind(dir.path()).unwrap();
        let ep = Endpoint::load(dir.path()).unwrap();
        let mut peer = TcpStream::connect((Ipv4Addr::LOCALHOST, ep.port)).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        peer.write_all(&[0; 16]).unwrap();
        assert_eq!(peer.read(&mut [0; 16]).unwrap(), 0);
        let mut client = connect(dir.path(), Instant::now() + SESSION).unwrap();
        client.send(&u32::MAX.to_be_bytes()).unwrap();
        assert!(client.read(&mut [0]).is_err());
        assert!(take().is_empty());
    }

    #[test]
    fn bounded_queue_rejects_batch_atomically() {
        let _lock = SERIAL.lock().unwrap();
        for _ in 0..MAX_QUEUE - 1 {
            enqueue(vec![]).unwrap();
        }
        assert!(enqueue(vec![Request::Link("jetclash://import".into())]).is_err());
        assert_eq!(take().len(), MAX_QUEUE - 1);
    }
}
