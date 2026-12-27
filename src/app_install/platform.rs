use super::*;

#[cfg(windows)]
pub(super) fn private_dir(parent: &Path, prefix: &str) -> Result<PathBuf> {
    use std::os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    };
    use std::ptr::null_mut;
    use windows_sys::Win32::{
        Security::*,
        Storage::FileSystem::{CreateDirectoryW, FILE_ALL_ACCESS},
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };

    // Set an inheritable, current-user-only DACL at creation. Tightening the
    // parent ACL afterwards would leave a window to open writable handles.
    let path = parent.join(format!("{prefix}{}", uuid::Uuid::new_v4().simple()));
    let name: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut token = null_mut();
    let mut user = [0usize; 64];
    let mut acl_storage = [0usize; 64];
    let acl = acl_storage.as_mut_ptr().cast();
    let mut descriptor = SECURITY_DESCRIPTOR::default();
    let sd = std::ptr::from_mut(&mut descriptor).cast();
    let mut len = 0;
    // SAFETY: the token is owned on success. The aligned buffers, absolute
    // descriptor, ACL, SID and terminated name live through CreateDirectoryW.
    unsafe {
        ensure!(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) != 0);
        let token = OwnedHandle::from_raw_handle(token);
        ensure!(
            GetTokenInformation(
                token.as_raw_handle(),
                TokenUser,
                user.as_mut_ptr().cast(),
                size_of_val(&user) as u32,
                &mut len,
            ) != 0
        );
        let sid = (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        ensure!(
            InitializeAcl(acl, size_of_val(&acl_storage) as u32, ACL_REVISION) != 0
                && AddAccessAllowedAceEx(
                    acl,
                    ACL_REVISION,
                    CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE,
                    FILE_ALL_ACCESS,
                    sid,
                ) != 0
                && InitializeSecurityDescriptor(sd, 1) != 0
                && SetSecurityDescriptorDacl(sd, 1, acl, 0) != 0
                && SetSecurityDescriptorControl(sd, SE_DACL_PROTECTED, SE_DACL_PROTECTED) != 0
        );
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        if CreateDirectoryW(name.as_ptr(), &attributes) == 0 {
            return Err(io::Error::last_os_error().into());
        }
        // Fail closed on volumes that ignore security descriptors.
        let mut actual = [0usize; 128];
        let sd = actual.as_mut_ptr().cast();
        let (mut control, mut revision, mut present, mut defaulted) = (0, 0, 0, 0);
        let (mut dacl, mut ace) = (null_mut(), null_mut());
        ensure!(
            GetFileSecurityW(
                name.as_ptr(),
                DACL_SECURITY_INFORMATION,
                sd,
                size_of_val(&actual) as u32,
                &mut len,
            ) != 0
                && GetSecurityDescriptorControl(sd, &mut control, &mut revision) != 0
                && control & SE_DACL_PROTECTED != 0
                && GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) != 0
                && present != 0
                && !dacl.is_null()
                && (*dacl).AceCount == 1
                && GetAce(dacl, 0, &mut ace) != 0
        );
        let ace = ace.cast::<ACCESS_ALLOWED_ACE>();
        ensure!(
            (*ace).Header.AceType == 0
                && u32::from((*ace).Header.AceFlags) == CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE
                && (*ace).Mask == FILE_ALL_ACCESS
                && EqualSid(sid, std::ptr::addr_of_mut!((*ace).SidStart).cast()) != 0
        );
    }
    Ok(path)
}

#[cfg(unix)]
pub(super) fn caller() -> Result<PathBuf> {
    // SAFETY: getppid takes no arguments.
    let pid = unsafe { libc::getppid() };
    ensure!(pid > 1);
    #[cfg(target_os = "macos")]
    let path = {
        use std::os::unix::ffi::OsStringExt;
        let mut bytes = vec![0u8; 4096];
        // SAFETY: bytes is writable for the supplied byte count.
        let n = unsafe { libc::proc_pidpath(pid, bytes.as_mut_ptr().cast(), bytes.len() as u32) };
        ensure!(n > 0);
        bytes.truncate(n as usize);
        PathBuf::from(std::ffi::OsString::from_vec(bytes))
    };
    #[cfg(not(target_os = "macos"))]
    let path = fs::read_link(format!("/proc/{pid}/exe"))?;
    ensure!(path == env::current_exe()?);
    Ok(path)
}

#[cfg(windows)]
fn pipe_parent() -> Result<(PathBuf, std::os::windows::io::OwnedHandle)> {
    use std::os::windows::{
        ffi::OsStringExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    };
    use windows_sys::Win32::System::{
        Pipes::GetNamedPipeServerProcessId,
        Threading::{
            OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
            QueryFullProcessImageNameW,
        },
    };
    let mut pid = 0;
    // SAFETY: the stdin handle is borrowed, and OpenProcess returns an owned handle.
    let parent = unsafe {
        ensure!(GetNamedPipeServerProcessId(io::stdin().as_raw_handle(), &mut pid) != 0);
        let handle = OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            pid,
        );
        ensure!(!handle.is_null());
        OwnedHandle::from_raw_handle(handle)
    };
    let mut buf = vec![0u16; 32768];
    let mut len = buf.len() as u32;
    // SAFETY: the output holds len UTF-16 units and the handle remains live.
    ensure!(
        unsafe {
            QueryFullProcessImageNameW(parent.as_raw_handle(), 0, buf.as_mut_ptr(), &mut len)
        } != 0
    );
    let path = PathBuf::from(std::ffi::OsString::from_wide(&buf[..len as usize]));
    inventory::parents(path.parent().context("Missing package")?)?;
    Ok((path.canonicalize()?, parent))
}

#[cfg(windows)]
fn check_copy(copy: &Path, path: &Path) -> Result<()> {
    ensure!(copy.file_name().is_some_and(|s| s == PROGRAM) && copy.file_name() == path.file_name());
    ensure!(
        path.parent()
            .and_then(Path::file_name)
            .is_some_and(|s| s == PACKAGE)
    );
    let dir = copy.parent().context("Missing helper directory")?;
    ensure!(
        dir.parent() == path.parent().and_then(Path::parent)
            && dir
                .file_name()
                .and_then(|s| s.to_str())
                .and_then(|s| s.strip_prefix(".jetclash-helper-"))
                .is_some_and(|s| s.len() == 32 && s.bytes().all(|c| c.is_ascii_hexdigit()))
    );
    Ok(())
}

#[cfg(windows)]
pub(super) fn caller() -> Result<PathBuf> {
    let (path, _) = pipe_parent()?;
    check_copy(&env::current_exe()?.canonicalize()?, &path)?;
    Ok(path)
}

#[cfg(windows)]
pub(super) fn copy_receipt(path: &Path, hash: &str) -> Result<String> {
    let dir = inventory::id(path.parent().context("Missing helper directory")?, true)?;
    let file = inventory::id(path, false)?;
    Ok(jetclash_updates::digest(
        format!("{dir:?}:{file:?}:{hash}").as_bytes(),
    ))
}

#[cfg(windows)]
pub(super) fn reap_helper() -> Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::Threading::WaitForSingleObject;
    // Never accept a cleanup path. Only the live server of our inherited pipe
    // may hand off its own image, and only in the sibling helper directory.
    let (path, process) = pipe_parent()?;
    check_copy(&path, &env::current_exe()?.canonicalize()?)?;
    let dir = path
        .parent()
        .context("Missing helper directory")?
        .to_owned();
    let directory = inventory::id(&dir, true)?;
    let file = inventory::id(&path, false)?;
    let hash = inventory::hash(&path)?;
    let mut receipt = [0; 64];
    io::stdin().read_exact(&mut receipt)?;
    ensure!(receipt == copy_receipt(&path, &hash)?.as_bytes());
    thread::Builder::new().spawn(move || {
        // SAFETY: process remains owned for the duration of the wait.
        if unsafe { WaitForSingleObject(process.as_raw_handle(), 180_000) } == 0 {
            drop(CopyGuard {
                dir,
                directory,
                file: Some(file),
                hash,
            });
        }
    })?;
    Ok(())
}

#[cfg(windows)]
pub(super) fn remove_copy(path: &Path, id: inventory::Id, hash: &str) -> Result<()> {
    use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
    use windows_sys::Win32::Storage::FileSystem::*;
    // Deny writes and renames from the final identity check through deletion.
    let handle = File::options()
        .access_mode(DELETE | FILE_GENERIC_READ)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    ensure!(inventory::handle_id(&handle, false)? == id && inventory::hash_file(&handle)? == hash);
    let info = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: the live handle and the disposition buffer match the specified class.
    ensure!(
        unsafe {
            SetFileInformationByHandle(
                handle.as_raw_handle(),
                FileDispositionInfo,
                std::ptr::from_ref(&info).cast(),
                size_of::<FILE_DISPOSITION_INFO>() as u32,
            )
        } != 0
    );
    Ok(())
}

#[cfg(target_os = "macos")]
pub(super) fn signature(path: &Path) -> Result<()> {
    for (name, identifier) in [
        ("Contents/MacOS/mihomo", "app.justus.JetClash.mihomo"),
        ("Contents/MacOS/jetclash-service", "app.justus.JetClash.tun"),
        ("", "app.justus.JetClash"),
    ] {
        let target = path.join(name);
        let run = |args: &[&str]| {
            Command::new("/usr/bin/codesign")
                .env_clear()
                .args(args)
                .arg(&target)
                .output()
        };
        ensure!(
            run(&["--verify", "--strict", "--all-architectures"])?
                .status
                .success()
        );
        let info = run(&["--display", "--verbose=4"])?;
        let text = String::from_utf8_lossy(&info.stderr);
        ensure!(
            info.status.success()
                && text
                    .lines()
                    .any(|s| s == format!("Identifier={identifier}"))
                && text.lines().any(|s| s == "Signature=adhoc")
                && text.lines().any(|s| s == "TeamIdentifier=not set")
                && text
                    .lines()
                    .any(|s| s.starts_with("CodeDirectory ") && s.contains("runtime"))
        );
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
pub(super) fn signature(_: &Path) -> Result<()> {
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn exchange(installed: &Path, staged: &Path) -> Result<()> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let a = CString::new(installed.as_os_str().as_bytes())?;
    let b = CString::new(staged.as_os_str().as_bytes())?;
    // SAFETY: both paths are valid C strings for the duration of the atomic swap.
    let rc = unsafe {
        #[cfg(target_os = "macos")]
        {
            libc::renamex_np(a.as_ptr(), b.as_ptr(), libc::RENAME_SWAP)
        }
        #[cfg(target_os = "linux")]
        {
            libc::renameat2(
                libc::AT_FDCWD,
                a.as_ptr(),
                libc::AT_FDCWD,
                b.as_ptr(),
                libc::RENAME_EXCHANGE,
            )
        }
    };
    if rc != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

#[cfg(windows)]
pub(super) fn exchange(installed: &Path, staged: &Path) -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::MoveFileW;
    // MoveFileW never replaces a destination. Allow a short grace period for
    // the exiting Windows process or an antivirus scanner to release a handle.
    fn move_dir(from: &Path, to: &Path) -> Result<()> {
        let wide = |p: &Path| p.as_os_str().encode_wide().chain([0]).collect::<Vec<_>>();
        let (from, to) = (wide(from), wide(to));
        let start = Instant::now();
        loop {
            // SAFETY: both paths are live, NUL-terminated wide strings.
            if unsafe { MoveFileW(from.as_ptr(), to.as_ptr()) } != 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            if !matches!(err.raw_os_error(), Some(5 | 32 | 33))
                || start.elapsed() > Duration::from_secs(5)
            {
                return Err(err.into());
            }
            thread::sleep(Duration::from_millis(50));
        }
    }
    let backup = staged.with_file_name("previous");
    move_dir(installed, &backup)?;
    if let Err(e) = move_dir(staged, installed) {
        move_dir(&backup, installed)?;
        return Err(e);
    }
    if let Err(e) = move_dir(&backup, staged) {
        move_dir(installed, staged)?;
        move_dir(&backup, installed)?;
        return Err(e);
    }
    Ok(())
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
pub(super) fn exchange(_: &Path, _: &Path) -> Result<()> {
    anyhow::bail!("Unsupported platform")
}
