//! Run the packaged desktop at medium integrity on a private USER desktop.
//! No service registration, elevation request or access to the input desktop.
use super::*;
use crate::runner::{
    installed,
    window::{self, Window},
};
use std::os::windows::io::{AsRawHandle, OwnedHandle};
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, RECT, WAIT_OBJECT_0, WAIT_TIMEOUT},
    Storage::FileSystem::CreateDirectoryW,
    System::Threading::{GetExitCodeProcess, TerminateProcess, WaitForSingleObject},
    UI::WindowsAndMessaging::{
        EnumWindows, GetClientRect, GetWindowTextW, GetWindowThreadProcessId, IsWindowVisible,
        PostMessageW, SW_HIDE, ShowWindowAsync, WM_CLOSE,
    },
};

struct Visible {
    pid: u32,
    window: HWND,
    multiple: bool,
}

unsafe extern "system" fn visit(hwnd: HWND, context: LPARAM) -> i32 {
    // SAFETY: EnumWindows calls us synchronously with the exclusive, live
    // search context. Only examine visible windows belonging to this child.
    unsafe {
        let found = &mut *(context as *mut Visible);
        let mut pid = 0;
        if GetWindowThreadProcessId(hwnd, &mut pid) == 0
            || pid != found.pid
            || IsWindowVisible(hwnd) == 0
        {
            return 1;
        }
        let mut rect = RECT::default();
        let mut title = [0u16; 32];
        let size = GetWindowTextW(hwnd, title.as_mut_ptr(), title.len() as i32);
        if size > 0
            && title[..size as usize]
                .iter()
                .copied()
                .eq("JetClash".encode_utf16())
            && GetClientRect(hwnd, &mut rect) != 0
            && rect.right >= 780
            && rect.bottom >= 500
        {
            found.multiple |= !found.window.is_null();
            found.window = hwnd;
        }
    }
    1
}

struct Child {
    process: OwnedHandle,
    pid: u32,
}

impl Child {
    fn find(&self) -> Result<HWND> {
        let mut found = Visible {
            pid: self.pid,
            window: null_mut(),
            multiple: false,
        };
        // SAFETY: the search data outlives the synchronous enumeration. Keep
        // the child handle pinned across the window identity check.
        unsafe {
            ensure!(EnumWindows(Some(visit), (&raw mut found) as LPARAM) != 0);
            ensure!(!found.multiple, "Duplicate primary windows");
            if !found.window.is_null() {
                let mut pid = 0;
                ensure!(GetWindowThreadProcessId(found.window, &mut pid) != 0 && pid == self.pid);
                ensure!(WaitForSingleObject(self.process.as_raw_handle(), 0) == WAIT_TIMEOUT);
            }
        }
        Ok(found.window)
    }
}

impl Window for Child {
    fn exited(&mut self) -> Result<Option<i32>> {
        // SAFETY: this handle belongs exclusively to this launched child.
        unsafe {
            match WaitForSingleObject(self.process.as_raw_handle(), 0) {
                WAIT_TIMEOUT => Ok(None),
                WAIT_OBJECT_0 => {
                    let mut code = 0;
                    ensure!(GetExitCodeProcess(self.process.as_raw_handle(), &mut code) != 0);
                    Ok(Some(code as i32))
                }
                _ => bail!("Wait for packaged desktop failed"),
            }
        }
    }
    fn visible(&self) -> Result<bool> {
        Ok(!self.find()?.is_null())
    }
    fn hide(&self) -> Result<()> {
        let hwnd = self.find()?;
        // SAFETY: only the verified child window on our own private desktop.
        ensure!(!hwnd.is_null() && unsafe { ShowWindowAsync(hwnd, SW_HIDE) } != 0);
        Ok(())
    }
    fn quit(&self) -> Result<()> {
        let hwnd = self.find()?;
        // SAFETY: never post to a null handle or a different process.
        ensure!(!hwnd.is_null() && unsafe { PostMessageW(hwnd, WM_CLOSE, 0, 0) } != 0);
        Ok(())
    }
    fn kill(&mut self) -> Result<()> {
        // SAFETY: pinned handle from CreateProcessAsUserW, no PID lookup.
        ensure!(
            unsafe { TerminateProcess(self.process.as_raw_handle(), window::FORCED as u32) } != 0
        );
        Ok(())
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        if matches!(self.exited(), Ok(None)) && self.kill().is_ok() {
            // SAFETY: owned test process, bounded best-effort failure cleanup.
            unsafe {
                WaitForSingleObject(self.process.as_raw_handle(), 5000);
            }
        }
    }
}

#[test]
#[ignore = "opens a verified release window only on a disposable Windows VM"]
fn packaged_window() -> Result<()> {
    crate::runner::guard("Windows")?;
    ensure!(
        option_env!("JETCLASH_TEST_SCOPE") == Some("window")
            && option_env!("JETCLASH_TEST_GENERATION").is_none()
    );
    let (install, session) = administrator()?;
    installed::verify_desktop(&install.root.join("jetclash.exe"))?;
    package::absent(&install)?;
    let scratch = tempfile::tempdir()?;
    let acl = identity::Local::descriptor(&format!(
        "O:{0}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;{0})S:(ML;OICI;NW;;;ME)",
        install.owner
    ))?;
    let home = |name: &str| -> Result<_> {
        let path = scratch.path().join(name);
        // SAFETY: exclusive creation beneath the coordinator's new directory.
        ensure!(unsafe { CreateDirectoryW(wide(&path).as_ptr(), &acl.attributes()) } != 0);
        Ok(path)
    };
    let launch = |path: &Path, station: &mut standard::Station| -> Result<Child> {
        let (process, pid) = standard::window(path, station)?;
        let mut child = Child { process, pid };
        let desktop = Desktop::open(pid)
            .with_context(|| format!("Desktop identity, exit={:?}", child.exited().ok()))?;
        ensure!(desktop.session == session && desktop.owner == install.owner);
        Ok(child)
    };
    {
        let negative = home("headless")?;
        let mut station = standard::Station::create(&install.owner)?;
        window::reject_headless(&negative, || launch(&negative, &mut station))?;
    }
    let data = home("data")?;
    standard::Station::graphical(&install.owner, |station| {
        window::run(&data, || launch(&data, station))
    })?;
    package::absent(&install)?;
    scratch.close()?;
    Ok(())
}
