//! Launch a non-administrative copy of this same test executable. Only reduce
//! our own rights. No account creation, credentials or changes to UAC policy.
use super::*;
use std::{
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
};
use windows_sys::Win32::{
    Foundation::WAIT_OBJECT_0,
    Security::*,
    System::{SystemServices::SE_GROUP_INTEGRITY, Threading::*},
};

fn succeeded(result: i32) -> io::Result<()> {
    if result == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn restricted() -> Result<OwnedHandle> {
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
        Ok(limited)
    }
}

pub(super) fn spawn(pipe: &str) -> Result<(OwnedHandle, u32)> {
    let token = restricted().context("Restrict the CI runner's own token")?;
    let exe = std::env::current_exe()?;
    let mut command = wide(format!(
        r#""{}" --ignored --exact windows::scm::runner::standard_client --test-threads=1 --color=never"#,
        exe.display()
    ));
    let mut env = Vec::new();
    for key in [
        "CARGO_NET_OFFLINE",
        "GITHUB_ACTIONS",
        "GITHUB_EVENT_NAME",
        "GITHUB_REF",
        "GITHUB_REPOSITORY",
        "GITHUB_SHA",
        "JETCLASH_SERVICE_CI",
        "JETCLASH_TEST_PARENT",
        "JETCLASH_TEST_PIPE",
        "JETCLASH_TEST_SCOPE",
        "RUNNER_ENVIRONMENT",
        "RUNNER_OS",
        "SystemRoot",
        "TEMP",
        "TMP",
        "USERPROFILE",
        "windir",
    ] {
        let value = match key {
            "JETCLASH_TEST_PARENT" => std::process::id().to_string(),
            "JETCLASH_TEST_PIPE" => pipe.to_owned(),
            _ => std::env::var(key)?,
        };
        env.extend(wide(format!("{key}={value}")));
    }
    env.push(0);
    let runtime = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as u32,
        ..Default::default()
    };
    let mut info = PROCESS_INFORMATION::default();
    // SAFETY: one fixed test, a freshly restricted primary token, no inherited
    // handles or console. The sorted UTF-16 environment is double terminated.
    unsafe {
        succeeded(CreateProcessAsUserW(
            token.as_raw_handle(),
            wide(&exe).as_ptr(),
            command.as_mut_ptr(),
            null(),
            null(),
            0,
            CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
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
    let mut code = 1;
    // SAFETY: the test owns this child handle for the entire wait.
    unsafe {
        ensure!(WaitForSingleObject(process.as_raw_handle(), 10_000) == WAIT_OBJECT_0);
        succeeded(GetExitCodeProcess(process.as_raw_handle(), &mut code))?;
    }
    ensure!(code == 0, "Standard client failed: {code}");
    Ok(())
}
