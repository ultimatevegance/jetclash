//! Bind a grant to a protected, machine-wide installation and the original
//! interactive account. In particular, over-the-shoulder UAC must never grant
//! the administrator's account access in place of the requesting desktop.
use super::{
    INVALID,
    acl::{ADMINS, Object, Permissions, SYSTEM},
    wide,
};
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    ffi::{OsString, c_void},
    fs::File,
    io::Read,
    os::windows::{
        ffi::OsStringExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    ptr::null_mut,
};
use windows_sys::Win32::{
    Foundation::{ERROR_ALREADY_EXISTS, GetLastError, HANDLE, LocalFree, WAIT_TIMEOUT},
    Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER,
        Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
            GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
        },
        DACL_SECURITY_INFORMATION, GetAce, GetLengthSid, GetSecurityDescriptorControl,
        GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, GetTokenInformation, IsValidAcl,
        IsValidSecurityDescriptor, IsValidSid, IsWellKnownSid, OWNER_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED, SECURITY_ATTRIBUTES,
        SetKernelObjectSecurity, TOKEN_ELEVATION, TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TOKEN_USER,
        TokenElevation, TokenIntegrityLevel, TokenUser, WinMediumLabelSid,
    },
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateDirectoryW, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle,
    },
    System::{
        Com::CoTaskMemFree,
        RemoteDesktop::{ProcessIdToSessionId, WTSGetActiveConsoleSessionId},
        SystemServices::{ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE},
        Threading::{
            GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_ALL_ACCESS,
            PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, QueryFullProcessImageNameW,
            WaitForSingleObject,
        },
    },
    UI::Shell::{FOLDERID_ProgramFiles, SHGetKnownFolderPath},
};

const SERVICE: &str = "jetclash-service.exe";
const APP: &str = "jetclash.exe";
const PRIVATE_ACL: &str = "O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
const MAX_IMAGE: u64 = 512 << 20;
const QUERY_PROCESS: u32 = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE;

pub(super) struct Local(*mut c_void);
impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: only successful LocalAlloc-family calls construct Local.
        unsafe {
            LocalFree(self.0);
        }
    }
}
impl Local {
    pub(super) fn descriptor(sddl: &str) -> Result<Self> {
        let mut data = null_mut();
        // SAFETY: the string is terminated and the output pointer is live.
        ensure!(
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    wide(sddl).as_ptr(),
                    SDDL_REVISION_1,
                    &mut data,
                    null_mut(),
                )
            } != 0,
            INVALID
        );
        Ok(Self(data))
    }
    pub(super) fn ptr(&self) -> *mut c_void {
        self.0
    }
    pub(super) fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.ptr(),
            bInheritHandle: 0,
        }
    }
}

unsafe fn string(ptr: *const u16) -> Result<String> {
    ensure!(!ptr.is_null(), INVALID);
    // SAFETY: the caller provides a Windows-owned, NUL-terminated string.
    unsafe {
        let mut len = 0;
        while len < 32768 && *ptr.add(len) != 0 {
            len += 1;
        }
        ensure!(len < 32768, INVALID);
        Ok(String::from_utf16(std::slice::from_raw_parts(ptr, len))?)
    }
}

fn sid(value: PSID) -> Result<String> {
    let mut text = null_mut();
    // SAFETY: value is part of a live OS-returned token or descriptor. The
    // converted SID is freed as soon as it has been copied.
    unsafe {
        ensure!(
            !value.is_null()
                && IsValidSid(value) != 0
                && ConvertSidToStringSidW(value, &mut text) != 0,
            INVALID
        );
        let _buf = Local(text.cast());
        string(text)
    }
}

/// Only a single canonical SID from a process token may be interpolated into
/// service configuration and SDDL. Never accept an account name from IPC.
fn user_sid(s: &str) -> bool {
    (s.starts_with("S-1-5-21-") || s.starts_with("S-1-12-1-"))
        && s.split('-').count() == 8
        && s.split('-')
            .skip(1)
            .all(|part| part.parse::<u32>().is_ok_and(|n| n.to_string() == part))
}

// The SCM grant and the separate process object have different access masks.
// In particular, the desktop must be able to pin and wait for a LocalSystem
// process without being able to duplicate its handles or terminate it.
pub(super) fn grant_descriptor(owner: &str, full: u32, limited: u32) -> Result<Local> {
    ensure!(user_sid(owner), INVALID);
    Local::descriptor(&format!(
        "O:BAD:P(A;;0x{full:x};;;SY)(A;;0x{full:x};;;BA)(A;;0x{limited:x};;;{owner})"
    ))
}

/// # Safety
/// `data` must be a live, OS-produced security descriptor for the duration
/// of this call. No SID or ACL borrowed from it escapes.
pub(super) unsafe fn verify_grant(
    data: PSECURITY_DESCRIPTOR,
    user: &str,
    full: u32,
    limited: u32,
) -> Result<()> {
    let (mut owner, mut dacl, mut defaulted, mut present) = (null_mut(), null_mut(), 0, 0);
    ensure!(user_sid(user), INVALID);
    // SAFETY: all returned pointers refer to the owned descriptor above.
    unsafe {
        ensure!(
            IsValidSecurityDescriptor(data) != 0
                && GetSecurityDescriptorOwner(data, &mut owner, &mut defaulted) != 0
                && matches!(sid(owner)?.as_str(), SYSTEM | ADMINS)
                && GetSecurityDescriptorDacl(data, &mut present, &mut dacl, &mut defaulted) != 0
                && present != 0
                && !dacl.is_null()
                && IsValidAcl(dacl) != 0
                && (*dacl).AceCount == 3,
            INVALID
        );
        let mut seen = 0u8;
        for i in 0..3 {
            let mut ptr = null_mut();
            ensure!(GetAce(dacl, i, &mut ptr) != 0 && !ptr.is_null(), INVALID);
            let header = &*ptr.cast::<ACE_HEADER>();
            ensure!(
                u32::from(header.AceType) == ACCESS_ALLOWED_ACE_TYPE
                    && header.AceFlags == 0
                    && usize::from(header.AceSize) >= size_of::<ACCESS_ALLOWED_ACE>(),
                INVALID
            );
            let ace = &*ptr.cast::<ACCESS_ALLOWED_ACE>();
            let value = (&raw const ace.SidStart).cast_mut().cast();
            let who = sid(value)?;
            ensure!(
                usize::from(header.AceSize)
                    == std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart)
                        + GetLengthSid(value) as usize,
                INVALID
            );
            seen |= match who.as_str() {
                SYSTEM if ace.Mask == full => 1,
                ADMINS if ace.Mask == full => 2,
                s if s == user && ace.Mask == limited => 4,
                _ => anyhow::bail!(INVALID),
            };
        }
        ensure!(seen == 7, INVALID);
    }
    Ok(())
}

pub fn allow_server_query(install: &Installation) -> Result<()> {
    elevated(true)?;
    install.verify_helper()?;
    let descriptor = grant_descriptor(&install.owner, PROCESS_ALL_ACCESS, QUERY_PROCESS)?;
    // SAFETY: only the service's own process is affected. Leave the existing
    // LocalSystem owner and the process integrity label unchanged.
    ensure!(
        unsafe {
            SetKernelObjectSecurity(
                GetCurrentProcess(),
                DACL_SECURITY_INFORMATION,
                descriptor.ptr(),
            )
        } != 0,
        INVALID
    );
    Ok(())
}

fn permissions(file: &File, object: Object) -> Result<()> {
    let (mut owner, mut acl, mut data) = (null_mut(), null_mut(), null_mut());
    // SAFETY: keep the OS-returned descriptor alive for the entire check.
    unsafe {
        ensure!(
            GetSecurityInfo(
                file.as_raw_handle(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                &mut acl,
                null_mut(),
                &mut data
            ) == 0,
            INVALID
        );
        let _descriptor = Local(data);
        verify_permissions(data, object)
    }
}

// SAFETY: caller must provide a live, OS-produced security descriptor.
unsafe fn verify_permissions(data: PSECURITY_DESCRIPTOR, object: Object) -> Result<()> {
    let (mut owner, mut acl, mut defaulted, mut present) = (null_mut(), null_mut(), 0, 0);
    let (mut control, mut revision) = (0, 0);
    // SAFETY: all SID and ACE pointers are borrowed from the descriptor.
    unsafe {
        ensure!(
            !data.is_null()
                && IsValidSecurityDescriptor(data) != 0
                && GetSecurityDescriptorOwner(data, &mut owner, &mut defaulted) != 0
                && GetSecurityDescriptorDacl(data, &mut present, &mut acl, &mut defaulted) != 0
                && present != 0
                && !acl.is_null()
                && IsValidAcl(acl) != 0
                && GetSecurityDescriptorControl(data, &mut control, &mut revision) != 0,
            INVALID
        );
        let mut permissions =
            Permissions::new(object, &sid(owner)?, control & SE_DACL_PROTECTED != 0)?;
        for index in 0..(*acl).AceCount {
            let mut raw = null_mut();
            ensure!(
                GetAce(acl, index.into(), &mut raw) != 0 && !raw.is_null(),
                INVALID
            );
            let header = &*raw.cast::<ACE_HEADER>();
            if object == Object::Package && u32::from(header.AceType) == ACCESS_DENIED_ACE_TYPE {
                continue;
            }
            ensure!(
                u32::from(header.AceType) == ACCESS_ALLOWED_ACE_TYPE
                    && usize::from(header.AceSize) >= size_of::<ACCESS_ALLOWED_ACE>(),
                INVALID
            );
            let ace = &*raw.cast::<ACCESS_ALLOWED_ACE>();
            let value = (&raw const ace.SidStart).cast_mut().cast();
            let who = sid(value)?;
            ensure!(
                usize::from(header.AceSize)
                    == std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart)
                        + GetLengthSid(value) as usize,
                INVALID
            );
            permissions.allow(&who, ace.Mask, u32::from(header.AceFlags))?;
        }
        permissions.finish()
    }
}

pub(crate) fn single_file(file: &File) -> Result<()> {
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
        INVALID
    );
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle and correctly sized output are both live.
    ensure!(
        unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } != 0
            && info.nNumberOfLinks == 1,
        INVALID
    );
    Ok(())
}

/// Descendants inherit the protected root's system/administrator ACL. They
/// need not opt out of inheritance, but must never introduce another writer.
pub fn private_file(file: &File) -> Result<()> {
    single_file(file)?;
    permissions(file, Object::PrivateFile)
}

pub fn private_directory(path: &Path) -> Result<()> {
    let file = File::options()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_dir() && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
        INVALID
    );
    permissions(&file, Object::PrivateDirectory)
}

fn checked(path: &Path, directory: bool, object: Object) -> Result<File> {
    let file = File::options()
        .read(true)
        .share_mode(if directory {
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
        } else {
            FILE_SHARE_READ
        })
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    let meta = file.metadata()?;
    ensure!(
        meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
            && if directory {
                meta.is_dir()
            } else {
                meta.is_file()
            },
        INVALID
    );
    permissions(&file, object)?;
    if !directory {
        single_file(&file)?;
    }
    Ok(file)
}

pub fn installed_file(path: &Path) -> Result<File> {
    checked(path, false, Object::Package)
}

pub fn program_dir() -> Result<PathBuf> {
    let mut path = null_mut();
    // SAFETY: a known-folder GUID and a live output pointer. Always release
    // the shell allocation, including when the lookup fails.
    let base = unsafe {
        let hr = SHGetKnownFolderPath(&FOLDERID_ProgramFiles, 0, null_mut(), &mut path);
        let text = if hr >= 0 {
            string(path)
        } else {
            Err(anyhow::anyhow!(INVALID))
        };
        CoTaskMemFree(path.cast());
        PathBuf::from(text?)
    };
    let text = base.to_str().context(INVALID)?.as_bytes();
    ensure!(
        text.len() > 3
            && text[0].is_ascii_alphabetic()
            && text[1..3] == *b":\\"
            && !text.contains(&b'"')
            && !text.contains(&b'%'),
        INVALID
    );
    Ok(base.join("JetClash"))
}

fn same(path: &Path, expected: &Path) -> bool {
    path.to_str()
        .is_some_and(|p| expected.to_str().is_some_and(|e| p.eq_ignore_ascii_case(e)))
}

fn verified_dir() -> Result<PathBuf> {
    let dir = program_dir()?;
    checked(dir.parent().context(INVALID)?, true, Object::Package)?;
    checked(&dir, true, Object::Package)?;
    let canonical = dir.canonicalize()?;
    ensure!(
        canonical
            .to_str()
            .and_then(|s| s.strip_prefix(r"\\?\"))
            .is_some_and(|s| same(Path::new(s), &dir)),
        INVALID
    );
    Ok(dir)
}

pub fn private_root() -> Result<PathBuf> {
    let root = verified_dir()?.join("service-data");
    if !root.try_exists()? {
        elevated(true)?;
        let sd = Local::descriptor(PRIVATE_ACL)?;
        let path = wide(&root);
        // SAFETY: create with the restrictive descriptor atomically. Never
        // adopt a preexisting directory without verifying its ACL and type.
        unsafe {
            if CreateDirectoryW(path.as_ptr(), &sd.attributes()) == 0 {
                ensure!(GetLastError() == ERROR_ALREADY_EXISTS, INVALID);
            }
        }
    }
    checked(&root, true, Object::PrivateRoot)?;
    Ok(root)
}

fn digest(file: &File) -> Result<String> {
    let len = file.metadata()?.len();
    ensure!((1..=MAX_IMAGE).contains(&len), INVALID);
    let mut hash = Sha256::new();
    ensure!(
        std::io::copy(&mut file.take(MAX_IMAGE + 1), &mut hash)? == len,
        INVALID
    );
    Ok(format!("{:x}", hash.finalize()))
}

fn process(pid: u32) -> Result<OwnedHandle> {
    ensure!(pid > 4, INVALID);
    // SAFETY: only request query/wait access and own each result exactly once.
    unsafe {
        let handle = OpenProcess(QUERY_PROCESS, 0, pid);
        ensure!(!handle.is_null(), INVALID);
        Ok(OwnedHandle::from_raw_handle(handle))
    }
}

pub fn image(handle: &OwnedHandle, expected: &Path) -> Result<()> {
    let mut buffer = vec![0u16; 32768];
    let mut len = buffer.len() as u32;
    // SAFETY: the query writes at most len UTF-16 code units.
    ensure!(
        unsafe {
            QueryFullProcessImageNameW(handle.as_raw_handle(), 0, buffer.as_mut_ptr(), &mut len)
        } != 0,
        INVALID
    );
    let path = OsString::from_wide(&buffer[..len as usize]);
    ensure!(same(Path::new(&path), expected), INVALID);
    Ok(())
}

struct Account {
    sid: String,
    elevated: bool,
    medium: bool,
}

fn account(handle: HANDLE) -> Result<Account> {
    let mut token = null_mut();
    // SAFETY: OpenProcessToken returns one owned handle. The aligned buffer
    // includes enough space for a TOKEN_USER and SECURITY_MAX_SID_SIZE.
    unsafe {
        ensure!(
            OpenProcessToken(handle, TOKEN_QUERY, &mut token) != 0,
            INVALID
        );
        let token = OwnedHandle::from_raw_handle(token);
        let mut storage = [0usize; 64];
        let mut n = 0;
        ensure!(
            GetTokenInformation(
                token.as_raw_handle(),
                TokenUser,
                storage.as_mut_ptr().cast(),
                size_of_val(&storage) as u32,
                &mut n
            ) != 0
                && n as usize >= size_of::<TOKEN_USER>(),
            INVALID
        );
        let user = &*storage.as_ptr().cast::<TOKEN_USER>();
        let sid = sid(user.User.Sid)?;
        let mut elevation = TOKEN_ELEVATION::default();
        ensure!(
            GetTokenInformation(
                token.as_raw_handle(),
                TokenElevation,
                (&raw mut elevation).cast(),
                size_of_val(&elevation) as u32,
                &mut n
            ) != 0,
            INVALID
        );
        ensure!(
            GetTokenInformation(
                token.as_raw_handle(),
                TokenIntegrityLevel,
                storage.as_mut_ptr().cast(),
                size_of_val(&storage) as u32,
                &mut n
            ) != 0
                && n as usize >= size_of::<TOKEN_MANDATORY_LABEL>(),
            INVALID
        );
        let label = &*storage.as_ptr().cast::<TOKEN_MANDATORY_LABEL>();
        Ok(Account {
            sid,
            elevated: elevation.TokenIsElevated != 0,
            medium: IsWellKnownSid(label.Label.Sid, WinMediumLabelSid) != 0,
        })
    }
}

pub fn elevated(system: bool) -> Result<()> {
    let process = process(std::process::id())?;
    let user = account(process.as_raw_handle())?;
    ensure!(user.elevated && (user.sid == SYSTEM) == system, INVALID);
    Ok(())
}

#[cfg(test)]
pub(super) fn test_account() -> Result<String> {
    let handle = process(std::process::id())?;
    Ok(account(handle.as_raw_handle())?.sid)
}

pub fn active_session(session: u32) -> bool {
    // SAFETY: read-only query. A detached terminal session is never accepted.
    session != 0 && session != u32::MAX && unsafe { WTSGetActiveConsoleSessionId() } == session
}

pub struct Desktop {
    process: OwnedHandle,
    pub session: u32,
    pub pid: u32,
    pub owner: String,
}

impl Desktop {
    pub fn open(pid: u32) -> Result<Self> {
        let process = process(pid)?;
        let handle = process.as_raw_handle();
        let mut session = 0;
        // SAFETY: the process handle pins the PID across both queries.
        ensure!(
            unsafe { ProcessIdToSessionId(pid, &mut session) } != 0 && active_session(session),
            INVALID
        );
        image(&process, &program_dir()?.join(APP))?;
        let user = account(handle)?;
        ensure!(
            user_sid(&user.sid) && !user.elevated && user.medium,
            INVALID
        );
        let client = Self {
            process,
            session,
            pid,
            owner: user.sid,
        };
        ensure!(client.alive(), INVALID);
        Ok(client)
    }

    pub fn alive(&self) -> bool {
        // SAFETY: the handle has SYNCHRONIZE and is valid for this borrow.
        active_session(self.session)
            && unsafe { WaitForSingleObject(self.process.as_raw_handle(), 0) } == WAIT_TIMEOUT
    }
}

pub struct Installation {
    pub root: PathBuf,
    pub owner: String,
    pub service_hash: String,
    pub desktop_hash: String,
    // Deny write/delete sharing through the entire operation, including UAC.
    _pins: [File; 2],
}

impl Installation {
    pub fn open(owner: String) -> Result<Self> {
        ensure!(user_sid(&owner), INVALID);
        let root = verified_dir()?;
        let app = installed_file(&root.join(APP))?;
        let service = installed_file(&root.join(SERVICE))?;
        let desktop_hash = digest(&app)?;
        let service_hash = digest(&service)?;
        Ok(Self {
            root,
            owner,
            desktop_hash,
            service_hash,
            _pins: [app, service],
        })
    }

    pub(super) fn desktop() -> Result<Self> {
        let client = Desktop::open(std::process::id())?;
        let install = Self::open(client.owner)?;
        let pin = option_env!("JETCLASH_PACKAGED_SERVICE").context(INVALID)?;
        ensure!(
            pin == format!("jetclash-service:{}", install.service_hash),
            INVALID
        );
        Ok(install)
    }

    pub fn helper(&self) -> PathBuf {
        self.root.join(SERVICE)
    }

    pub fn engines(&self) -> Result<PathBuf> {
        let dir = self.root.join("engines");
        checked(&dir, true, Object::Package)?;
        Ok(dir)
    }

    pub fn verify_helper(&self) -> Result<()> {
        ensure!(same(&std::env::current_exe()?, &self.helper()), INVALID);
        Ok(())
    }

    pub fn verify_server(&self, pid: u32) -> Result<OwnedHandle> {
        let handle = process(pid)?;
        image(&handle, &self.helper())?;
        // SAFETY: query a pinned process. The desktop has no token or stop
        // privileges on LocalSystem; SCM independently attests its account.
        let mut session = u32::MAX;
        ensure!(
            unsafe { ProcessIdToSessionId(pid, &mut session) } != 0 && session == 0,
            INVALID
        );
        Ok(handle)
    }
}

#[cfg(test)]
mod tests {
    use super::super::acl::INSTALLER;
    use super::*;

    #[test]
    fn windows_decoded_descriptors_must_protect_new_session_files() -> Result<()> {
        let verify = |s: &str, object| -> Result<bool> {
            let descriptor = Local::descriptor(s)?;
            // SAFETY: converted from SDDL by Windows, still owned here.
            Ok(unsafe { verify_permissions(descriptor.ptr(), object) }.is_ok())
        };
        assert!(verify(PRIVATE_ACL, Object::PrivateRoot)?);
        assert!(verify(
            "O:SYD:(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)",
            Object::PrivateDirectory
        )?);
        assert!(verify(
            "O:BAD:(A;ID;FA;;;BA)(A;ID;FA;;;SY)",
            Object::PrivateFile
        )?);
        for sddl in [
            PRIVATE_ACL.replace("D:P", "D:"),
            PRIVATE_ACL.replace("O:SY", "O:BU"),
            PRIVATE_ACL.replace("OICI", "OI"),
            PRIVATE_ACL.replace("OICI", "OICIIO"),
            PRIVATE_ACL.replace(";;;BA", ";;;SY"),
            format!("{PRIVATE_ACL}(A;OICI;FR;;;BU)"),
            "O:SYD:P".into(),
            "O:SY".into(),
        ] {
            assert!(!verify(&sddl, Object::PrivateRoot)?);
        }
        assert!(verify(
            "O:BAD:(A;;FA;;;SY)(A;;FRFX;;;BU)(A;OICIIO;FA;;;CO)",
            Object::Package
        )?);
        assert!(!verify("O:BAD:(A;;FA;;;SY)(A;;FW;;;BU)", Object::Package)?);
        Ok(())
    }

    #[test]
    fn a_second_hard_link_invalidates_the_open_file() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let source = tmp.path().join("source");
        let other = tmp.path().join("other");
        let file = File::create_new(&source)?;
        single_file(&file)?;
        std::fs::hard_link(&source, &other)?;
        assert!(single_file(&file).is_err());
        std::fs::remove_file(other)?;
        single_file(&file)
    }

    #[test]
    fn grants_only_contain_canonical_user_sids() {
        for s in ["S-1-5-21-123-123-456-1001", "S-1-12-1-1-2-3-4"] {
            assert!(user_sid(s));
        }
        for s in [
            "BU",
            SYSTEM,
            ADMINS,
            INSTALLER,
            "S-1-5-21-1-2-3-4)",
            "S-1-5-21-1-2-3-04",
            "S-1-5-21-1-2-3-4-5",
            "S-1-5-21-1-2-3-4294967296",
        ] {
            assert!(!user_sid(s));
        }
    }

    #[test]
    fn an_owner_can_only_query_and_wait_for_the_service_process() -> Result<()> {
        use windows_sys::Win32::System::Threading::{
            PROCESS_CREATE_THREAD, PROCESS_DUP_HANDLE, PROCESS_TERMINATE, PROCESS_VM_WRITE,
        };
        let owner = "S-1-5-21-123-123-456-1001";
        for extra in [
            0,
            PROCESS_CREATE_THREAD,
            PROCESS_DUP_HANDLE,
            PROCESS_TERMINATE,
            PROCESS_VM_WRITE,
        ] {
            let descriptor = grant_descriptor(owner, PROCESS_ALL_ACCESS, QUERY_PROCESS | extra)?;
            // SAFETY: each fixture is allocated by the Windows SDDL parser.
            let result =
                unsafe { verify_grant(descriptor.ptr(), owner, PROCESS_ALL_ACCESS, QUERY_PROCESS) };
            assert_eq!(result.is_ok(), extra == 0);
        }
        Ok(())
    }
}
