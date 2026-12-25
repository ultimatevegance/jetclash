//! Launch the installed test client without administrator rights. Only reduce
//! our own rights. No account creation, credentials or changes to UAC policy.
use super::*;
use std::{
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
};
use windows_sys::Win32::{
    Foundation::{GENERIC_ALL, WAIT_OBJECT_0},
    Security::*,
    System::{StationsAndDesktops::*, SystemServices::SE_GROUP_INTEGRITY, Threading::*},
    UI::WindowsAndMessaging::{CWF_CREATE_ONLY, WSF_VISIBLE},
};

fn succeeded(result: i32) -> io::Result<()> {
    if result == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn restricted(acl: &identity::Local) -> Result<OwnedHandle> {
    #[repr(C)]
    #[derive(Default)]
    struct Label {
        header: TOKEN_MANDATORY_LABEL,
        sid: [usize; 16],
    }
    let mut original = null_mut();
    let mut limited = null_mut();
    let mut label = Label::default();
    let mut size = size_of_val(&label.sid) as u32;
    // SAFETY: all token handles are owned once. The aligned SDK buffer fits
    // a well-known SID and is reused only after the previous call returns.
    unsafe {
        succeeded(OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT,
            &mut original,
        ))?;
        let original = OwnedHandle::from_raw_handle(original);
        let group = SID_AND_ATTRIBUTES {
            Sid: label.sid.as_mut_ptr().cast(),
            Attributes: 0,
        };
        succeeded(CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            null_mut(),
            group.Sid,
            &mut size,
        ))?;
        succeeded(CreateRestrictedToken(
            original.as_raw_handle(),
            DISABLE_MAX_PRIVILEGE | LUA_TOKEN,
            1,
            &group,
            0,
            null(),
            0,
            null(),
            &mut limited,
        ))?;
        let limited = OwnedHandle::from_raw_handle(limited);
        size = size_of_val(&label.sid) as u32;
        succeeded(CreateWellKnownSid(
            WinMediumLabelSid,
            null_mut(),
            group.Sid,
            &mut size,
        ))?;
        label.header.Label = group;
        label.header.Label.Attributes = SE_GROUP_INTEGRITY as u32;
        succeeded(SetTokenInformation(
            limited.as_raw_handle(),
            TokenIntegrityLevel,
            (&raw const label).cast(),
            size_of_val(&label.header) as u32 + size,
        ))?;
        // A high-integrity runner may use Administrators as its default
        // owner and grant only that group and SYSTEM access to new objects.
        // The child cannot rely on that group. Set defaults on this one
        // restricted token, including for objects created by the DLL loader.
        let mut owner = TOKEN_OWNER::default();
        let mut dacl = TOKEN_DEFAULT_DACL::default();
        let (mut defaulted, mut present) = (0, 0);
        succeeded(GetSecurityDescriptorOwner(
            acl.ptr(),
            &mut owner.Owner,
            &mut defaulted,
        ))?;
        succeeded(GetSecurityDescriptorDacl(
            acl.ptr(),
            &mut present,
            &mut dacl.DefaultDacl,
            &mut defaulted,
        ))?;
        ensure!(present != 0 && !dacl.DefaultDacl.is_null() && !owner.Owner.is_null());
        succeeded(SetTokenInformation(
            limited.as_raw_handle(),
            TokenOwner,
            (&raw const owner).cast(),
            size_of_val(&owner) as u32,
        ))
        .context("Restricted test object owner")?;
        succeeded(SetTokenInformation(
            limited.as_raw_handle(),
            TokenDefaultDacl,
            (&raw const dacl).cast(),
            size_of_val(&dacl) as u32,
        ))
        .context("Restricted test object ACL")?;
        let mut elevation = TOKEN_ELEVATION::default();
        let mut used = 0;
        succeeded(GetTokenInformation(
            limited.as_raw_handle(),
            TokenElevation,
            (&raw mut elevation).cast(),
            size_of_val(&elevation) as u32,
            &mut used,
        ))?;
        ensure!(
            elevation.TokenIsElevated == 0,
            "The VM did not issue a non-elevated test token"
        );
        Ok(limited)
    }
}

// Console tests get an isolated noninteractive station. GPUI needs the
// console's existing visible station but gets a separate non-input desktop.
// Never change WinSta0's ACL or switch the session's input desktop.
pub(super) struct Station {
    owned_station: Option<HWINSTA>,
    desktop: HDESK,
    name: Vec<u16>,
    acl: identity::Local,
}

impl Drop for Station {
    fn drop(&mut self) {
        // SAFETY: these are owned USER objects, not ordinary kernel handles.
        unsafe {
            if !self.desktop.is_null() {
                CloseDesktop(self.desktop);
            }
            if let Some(handle) = self.owned_station {
                CloseWindowStation(handle);
            }
        }
    }
}

impl Station {
    fn acl(owner: &str) -> Result<identity::Local> {
        identity::Local::descriptor(&format!(
            "O:{owner}D:P(A;;GA;;;SY)(A;;GA;;;{owner})S:(ML;;NW;;;ME)"
        ))
    }

    pub(super) fn create(owner: &str) -> Result<Self> {
        let name = format!("JetClash-{}", uuid::Uuid::new_v4().simple());
        let acl = Self::acl(owner)?;
        let desktop = wide("Default");
        // SAFETY: this test is run alone. Associate only this test process
        // for the duration of CreateDesktopW, restoring its borrowed station
        // on success and on failure. No calls to SwitchDesktop are made.
        unsafe {
            let original = GetProcessWindowStation();
            ensure!(!original.is_null(), "No process window station");
            let handle = CreateWindowStationW(
                wide(&name).as_ptr(),
                CWF_CREATE_ONLY,
                GENERIC_ALL,
                &acl.attributes(),
            );
            if handle.is_null() {
                return Err(io::Error::last_os_error()).context("Create private window station");
            }
            let mut station = Self {
                owned_station: Some(handle),
                desktop: null_mut(),
                name: wide(format!(r"{name}\Default")),
                acl,
            };
            succeeded(SetProcessWindowStation(handle))?;
            station.desktop = CreateDesktopW(
                desktop.as_ptr(),
                null(),
                null(),
                0,
                GENERIC_ALL,
                &station.acl.attributes(),
            );
            let error = io::Error::last_os_error();
            succeeded(SetProcessWindowStation(original)).context("Restore window station")?;
            if station.desktop.is_null() {
                return Err(error).context("Create private desktop");
            }
            Ok(station)
        }
    }

    fn check_background(&self) -> Result<()> {
        let mut input = 1i32;
        // SAFETY: UOI_IO writes a BOOL. Only query our own desktop handle.
        unsafe {
            succeeded(GetUserObjectInformationW(
                self.desktop,
                UOI_IO,
                (&raw mut input).cast(),
                size_of_val(&input) as u32,
                null_mut(),
            ))?;
        }
        ensure!(input == 0, "Test desktop must not receive input");
        Ok(())
    }

    pub(super) fn graphical(owner: &str, test: impl FnOnce(&mut Self) -> Result<()>) -> Result<()> {
        ensure!(option_env!("JETCLASH_TEST_SCOPE") == Some("window"));
        let name = format!("JetClash-{}", uuid::Uuid::new_v4().simple());
        let acl = Self::acl(owner)?;
        let mut flags = USEROBJECTFLAGS::default();
        // SAFETY: use the same station visibility check as GPUI. The only
        // station with WSF_VISIBLE is WinSta0. Both original handles are
        // borrowed. Only the coordinator thread joins our new desktop.
        unsafe {
            let station = GetProcessWindowStation();
            let original = GetThreadDesktop(GetCurrentThreadId());
            ensure!(!station.is_null() && !original.is_null());
            succeeded(GetUserObjectInformationW(
                station,
                UOI_FLAGS,
                (&raw mut flags).cast(),
                size_of_val(&flags) as u32,
                null_mut(),
            ))?;
            ensure!(
                flags.dwFlags & WSF_VISIBLE as u32 != 0,
                "No graphical station"
            );
            let desktop = CreateDesktopW(
                wide(&name).as_ptr(),
                null(),
                null(),
                0,
                GENERIC_ALL,
                &acl.attributes(),
            );
            if desktop.is_null() {
                return Err(io::Error::last_os_error()).context("Create graphical test desktop");
            }
            let mut private = Self {
                owned_station: None,
                desktop,
                name: wide(format!(r"WinSta0\{name}")),
                acl,
            };
            let result = (|| {
                private.check_background()?;
                succeeded(SetThreadDesktop(desktop)).context("Enter private test desktop")?;
                test(&mut private)?;
                private.check_background()
            })();
            succeeded(SetThreadDesktop(original)).context("Restore test thread desktop")?;
            result
        }
    }
}

pub(super) fn spawn(pipe: &str, station: &mut Station) -> Result<(OwnedHandle, u32)> {
    let test = if option_env!("JETCLASH_TEST_SCOPE") == Some("desktop") {
        crate::runner::fixture::desktop_only()?;
        "installed_desktop"
    } else {
        ensure!(identity::program_dir()?.join("jetclash.exe") == std::env::current_exe()?);
        "windows::scm::runner::standard_client"
    };
    launch(
        Some(pipe),
        &format!("--ignored --exact {test} --test-threads=1 --color=never"),
        station,
        None,
    )
}

pub(super) fn packaged(
    probe: crate::runner::installed::Probe,
    station: &mut Station,
) -> Result<(OwnedHandle, u32)> {
    ensure!(option_env!("JETCLASH_TEST_SCOPE") == Some("installed"));
    launch(None, &probe.args().join(" "), station, None)
}

pub(super) fn window(home: &Path, station: &mut Station) -> Result<(OwnedHandle, u32)> {
    ensure!(option_env!("JETCLASH_TEST_SCOPE") == Some("window"));
    if station.owned_station.is_none() {
        station.check_background()?;
    }
    launch(None, "", station, Some(home))
}

fn launch(
    pipe: Option<&str>,
    args: &str,
    station: &mut Station,
    home: Option<&Path>,
) -> Result<(OwnedHandle, u32)> {
    let token = restricted(&station.acl).context("Restrict the CI runner's own token")?;
    let root = identity::program_dir()?;
    let exe = root.join("jetclash.exe");
    let mut command = wide(format!(r#""{}" {args}"#, exe.display()));
    let mut env = Vec::new();
    for key in [
        "CARGO_NET_OFFLINE",
        "GITHUB_ACTIONS",
        "GITHUB_EVENT_NAME",
        "GITHUB_REF",
        "GITHUB_REPOSITORY",
        "GITHUB_SHA",
        "JETCLASH_HOME",
        "JETCLASH_SERVICE_CI",
        "JETCLASH_TEST_PARENT",
        "JETCLASH_TEST_PIPE",
        "JETCLASH_TEST_SCOPE",
        "JETCLASH_TEST_TAKEOVER",
        "ProgramFiles",
        "RUNNER_ENVIRONMENT",
        "RUNNER_OS",
        "SystemRoot",
        "TEMP",
        "TMP",
        "USERPROFILE",
        "windir",
    ] {
        if pipe.is_none()
            && !matches!(
                key,
                "JETCLASH_HOME"
                    | "ProgramFiles"
                    | "SystemRoot"
                    | "TEMP"
                    | "TMP"
                    | "USERPROFILE"
                    | "windir"
            )
        {
            continue;
        }
        let value = match key {
            "JETCLASH_HOME" if home.is_some() => {
                home.context(INVALID)?.to_str().context(INVALID)?.to_owned()
            }
            "JETCLASH_HOME" if pipe.is_none() => {
                root.join("unused").to_str().context(INVALID)?.to_owned()
            }
            "JETCLASH_HOME" => continue,
            "JETCLASH_TEST_PARENT" => std::process::id().to_string(),
            "JETCLASH_TEST_PIPE" => pipe.context(INVALID)?.to_owned(),
            "JETCLASH_TEST_TAKEOVER" if option_env!("JETCLASH_TEST_SCOPE") != Some("takeover") => {
                continue;
            }
            _ => std::env::var(key)?,
        };
        env.extend(wide(format!("{key}={value}")));
    }
    env.push(0);
    let runtime = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as u32,
        lpDesktop: station.name.as_mut_ptr(),
        ..Default::default()
    };
    let mut info = PROCESS_INFORMATION::default();
    // SAFETY: fixed arguments, a freshly restricted primary token, no inherited
    // handles or console. The sorted UTF-16 environment is double terminated.
    unsafe {
        succeeded(CreateProcessAsUserW(
            token.as_raw_handle(),
            wide(&exe).as_ptr(),
            command.as_mut_ptr(),
            &station.acl.attributes(),
            &station.acl.attributes(),
            0,
            DETACHED_PROCESS | CREATE_UNICODE_ENVIRONMENT,
            env.as_ptr().cast(),
            wide(exe.parent().context(INVALID)?).as_ptr(),
            &runtime,
            &mut info,
        ))
        .context("Start standard client")?;
        drop(OwnedHandle::from_raw_handle(info.hThread));
        Ok((
            OwnedHandle::from_raw_handle(info.hProcess),
            info.dwProcessId,
        ))
    }
}

pub(super) fn exited(process: OwnedHandle) -> Result<()> {
    exit_code(process, 10_000, 0)
}

pub(super) fn exit_code(process: OwnedHandle, timeout: u32, expected: u32) -> Result<()> {
    let mut code = 1;
    // SAFETY: the test owns this child handle for the entire wait.
    unsafe {
        ensure!(WaitForSingleObject(process.as_raw_handle(), timeout) == WAIT_OBJECT_0);
        succeeded(GetExitCodeProcess(process.as_raw_handle(), &mut code))?;
    }
    ensure!(
        code == expected,
        "Standard client returned {code}, expected {expected}"
    );
    Ok(())
}
