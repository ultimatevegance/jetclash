//! Desktop WinINet LAN connection. No registry writes, WinHTTP changes, or
//! credential queries. FLAGS_UI is authoritative for the auto-detect switch.

use super::{
    ProxyStatus,
    desktop::{Backend, Config, Mode, Platform, State},
};
use anyhow::{Context, Result, ensure};
use std::{ffi::c_void, io, mem::size_of, ptr::null_mut};

pub(super) struct Preferences;

pub(super) fn supported() -> bool {
    true
}

const PER_CONNECTION: u32 = 75;
const SETTINGS_CHANGED: u32 = 39;
const REFRESH: u32 = 37;
const FLAGS: u32 = 1;
const SERVER: u32 = 2;
const BYPASS: u32 = 3;
const URL: u32 = 4;
const FLAGS_UI: u32 = 10;
const DIRECT: u32 = 1;
const MANUAL: u32 = DIRECT | 2;
const AUTO: u32 = DIRECT | 4;

// WinINet.h: INTERNET_PER_CONN_OPTIONW and INTERNET_PER_CONN_OPTION_LISTW.
#[repr(C)]
union Value {
    number: u32,
    string: *mut u16,
    _file_time: [u32; 2],
}

#[repr(C)]
struct OptionW {
    kind: u32,
    value: Value,
}

#[repr(C)]
struct Options {
    size: u32,
    connection: *mut u16,
    count: u32,
    error: u32,
    options: *mut OptionW,
}

#[link(name = "wininet")]
unsafe extern "system" {
    fn InternetQueryOptionW(
        handle: *mut c_void,
        option: u32,
        buffer: *mut c_void,
        length: *mut u32,
    ) -> i32;
    fn InternetSetOptionW(
        handle: *mut c_void,
        option: u32,
        buffer: *mut c_void,
        length: u32,
    ) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GlobalFree(memory: *mut c_void) -> *mut c_void;
    fn lstrlenW(string: *const u16) -> i32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegGetValueW(
        key: *mut c_void,
        path: *const u16,
        name: *const u16,
        flags: u32,
        kind: *mut u32,
        data: *mut c_void,
        size: *mut u32,
    ) -> i32;
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn check_scope() -> Result<()> {
    let key = wide(r"Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings");
    let name = wide("ProxySettingsPerUser");
    let mut value = 0u32;
    let mut size = 4;
    // SAFETY: predefined HKEY_LOCAL_MACHINE, terminated UTF-16 strings and
    // a four-byte DWORD destination. Missing policy defaults to per-user.
    let status = unsafe {
        RegGetValueW(
            -2147483646isize as *mut c_void,
            key.as_ptr(),
            name.as_ptr(),
            0x10,
            null_mut(),
            (&raw mut value).cast(),
            &mut size,
        )
    };
    ensure!(
        status == 2 || (status == 0 && value == 1),
        "Cannot confirm per-user WinINet proxy policy"
    );
    Ok(())
}

fn list(options: &mut [OptionW]) -> Options {
    Options {
        size: size_of::<Options>() as u32,
        connection: null_mut(), // default LAN connection
        count: options.len() as u32,
        error: 0,
        options: options.as_mut_ptr(),
    }
}

struct Strings(Vec<OptionW>);

impl Drop for Strings {
    fn drop(&mut self) {
        // SAFETY: all options after FLAGS_UI request strings. WinINet returns
        // a separate GlobalAlloc allocation for each non-null result.
        for item in self.0.iter().skip(1) {
            unsafe {
                if !item.value.string.is_null() {
                    GlobalFree(item.value.string.cast());
                }
            }
        }
    }
}

impl Strings {
    fn string(&self, index: usize) -> Result<String> {
        ensure!(index > 0, "Invalid WinINet option");
        // SAFETY: a successful query returned terminated UTF-16 buffers.
        // Keep the allocation alive through the conversion.
        unsafe {
            let ptr = self.0[index].value.string;
            if ptr.is_null() {
                return Ok(String::new());
            }
            let length = lstrlenW(ptr);
            ensure!((0..=32768).contains(&length), "Oversized WinINet option");
            Ok(String::from_utf16(std::slice::from_raw_parts(
                ptr,
                length as usize,
            ))?)
        }
    }
}

fn notify() -> Result<()> {
    for option in [SETTINGS_CHANGED, REFRESH] {
        // SAFETY: both notifications take a null handle and no payload.
        if unsafe { InternetSetOptionW(null_mut(), option, null_mut(), 0) } == 0 {
            return Err(io::Error::last_os_error()).context("Refresh WinINet settings");
        }
    }
    Ok(())
}

impl Strings {
    fn query(kinds: &[u32]) -> Result<Self> {
        ensure!(
            matches!(
                kinds,
                [FLAGS_UI, URL] | [FLAGS_UI, SERVER, BYPASS] | [FLAGS_UI, SERVER]
            ),
            "Invalid WinINet query"
        );
        let mut results = Strings(
            kinds
                .iter()
                .map(|&kind| OptionW {
                    kind,
                    value: Value { string: null_mut() },
                })
                .collect(),
        );
        let mut options = list(&mut results.0);
        let mut size = options.size;
        // SAFETY: option array and list remain live and writable for the call.
        if unsafe {
            InternetQueryOptionW(
                null_mut(),
                PER_CONNECTION,
                (&raw mut options).cast(),
                &mut size,
            )
        } == 0
        {
            return Err(io::Error::last_os_error()).context("Query WinINet LAN options");
        }
        Ok(results)
    }

    fn flags(&self) -> u32 {
        // SAFETY: all validated queries start with FLAGS_UI, a DWORD.
        unsafe { self.0[0].value.number }
    }
}

pub(super) fn inspect() -> Result<ProxyStatus> {
    // No PAC URL, bypass, registry policy, or credentials in this query.
    let result = Strings::query(&[FLAGS_UI, SERVER])?;
    let flags = result.flags();
    ensure!(flags & !15 == 0, "Unknown WinINet proxy flags");
    let mut status = ProxyStatus {
        service: "Windows · WinINet LAN".into(),
        manual: flags & 2 != 0,
        pac: flags & 4 != 0,
        auto_discovery: flags & 8 != 0,
        endpoints: Vec::new(),
    };
    if status.manual
        && let Ok(server) = result.string(1)
    {
        status.windows_servers(&server);
    }
    Ok(status)
}

impl Backend for Preferences {
    fn platform(&self) -> Platform {
        Platform::Windows
    }

    fn read(&self, pac: bool) -> Result<State> {
        check_scope()?;
        let results = Strings::query(if pac {
            &[FLAGS_UI, URL]
        } else {
            &[FLAGS_UI, SERVER, BYPASS]
        })?;
        let mode = match results.flags() {
            DIRECT => Mode::None,
            MANUAL => Mode::Manual,
            AUTO => Mode::Auto,
            _ => Mode::Other, // WPAD, mixed modes, or unknown flags
        };
        let config = if pac {
            Config::Pac {
                url: results.string(1)?,
            }
        } else {
            Config::Windows {
                server: results.string(1)?,
                bypass: results.string(2)?,
            }
        };
        Ok(State { mode, config })
    }

    fn replace(&self, expected: &State, desired: &State) -> Result<()> {
        let mut options = Vec::new();
        let mut buffers = Vec::new();
        let mut set = |kind, before: &str, after: &str| {
            if before != after {
                let mut buffer = wide(after);
                options.push(OptionW {
                    kind,
                    value: Value {
                        string: buffer.as_mut_ptr(),
                    },
                });
                buffers.push(buffer);
            }
        };
        match (&expected.config, &desired.config) {
            (Config::Pac { url: a }, Config::Pac { url: b }) => set(URL, a, b),
            (
                Config::Windows {
                    server: a,
                    bypass: b,
                },
                Config::Windows {
                    server: c,
                    bypass: d,
                },
            ) => {
                set(SERVER, a, c);
                set(BYPASS, b, d);
            }
            _ => anyhow::bail!("Invalid WinINet settings"),
        }
        let flags = match desired.mode {
            Mode::None => DIRECT,
            Mode::Manual => MANUAL,
            Mode::Auto => AUTO,
            Mode::Other => anyhow::bail!("Unsupported WinINet flags"),
        };
        ensure!(
            self.read(matches!(desired.config, Config::Pac { .. }))? == *expected,
            "WinINet proxy changed during update"
        );
        if expected != desired {
            options.push(OptionW {
                kind: FLAGS,
                value: Value { number: flags },
            });
            let mut request = list(&mut options);
            // SAFETY: all strings are NUL-terminated and retained by buffers;
            // the option list and array outlive the synchronous call.
            if unsafe {
                InternetSetOptionW(
                    null_mut(),
                    PER_CONNECTION,
                    (&raw mut request).cast(),
                    request.size,
                )
            } == 0
            {
                return Err(io::Error::last_os_error()).context("Set WinINet LAN options");
            }
        }
        // Also retry after a crash between persisting and notifying clients.
        notify()
    }
}
