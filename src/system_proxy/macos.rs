//! All native resources are confined to a single synchronous operation.
//! Create/Copy results are owned. Get results are borrowed from the enclosing
//! service, protocol or dictionary and never kept across a mutation.

use super::ProxyStatus;
use super::engine::{Backend, Bypass, Changes, Endpoint, PROTOCOLS, Pac, Session};
use anyhow::{Context, Result, ensure};
use std::{ffi::c_void, process::Command, ptr::null};

type Ref = *const c_void;
const SINT64: isize = 4; // kCFNumberSInt64Type

#[link(name = "SystemConfiguration", kind = "framework")]
unsafe extern "C" {
    fn SCError() -> i32;
    fn SCPreferencesCreate(alloc: Ref, name: Ref, id: Ref) -> Ref;
    fn SCDynamicStoreCopyValue(store: Ref, key: Ref) -> Ref;
    fn SCDynamicStoreCopyProxies(store: Ref) -> Ref;
    fn SCNetworkServiceCopy(prefs: Ref, id: Ref) -> Ref;
    fn SCNetworkServiceCopyAll(prefs: Ref) -> Ref;
    fn SCNetworkServiceGetServiceID(service: Ref) -> Ref;
    fn SCNetworkServiceGetName(service: Ref) -> Ref;
    fn SCNetworkServiceGetEnabled(service: Ref) -> u8;
    fn SCNetworkServiceCopyProtocol(service: Ref, kind: Ref) -> Ref;
    fn SCNetworkProtocolGetEnabled(protocol: Ref) -> u8;
    fn SCNetworkProtocolGetConfiguration(protocol: Ref) -> Ref;
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFRelease(value: Ref);
    fn CFGetTypeID(value: Ref) -> usize;
    fn CFDictionaryGetTypeID() -> usize;
    fn CFDictionaryGetValue(dict: Ref, key: Ref) -> Ref;
    fn CFDictionaryContainsKey(dict: Ref, key: Ref) -> u8;
    fn CFDictionaryCreateMutableCopy(alloc: Ref, capacity: isize, dict: Ref) -> Ref;
    #[cfg(test)]
    fn CFDictionarySetValue(dict: Ref, key: Ref, value: Ref);
    #[cfg(test)]
    fn CFDictionaryRemoveValue(dict: Ref, key: Ref);
    #[cfg(test)]
    static kCFTypeArrayCallBacks: u8;
    #[cfg(test)]
    fn CFArrayCreate(alloc: Ref, values: *const Ref, count: isize, callbacks: Ref) -> Ref;
    fn CFArrayGetTypeID() -> usize;
    fn CFArrayGetCount(array: Ref) -> isize;
    fn CFArrayGetValueAtIndex(array: Ref, index: isize) -> Ref;
    fn CFStringGetTypeID() -> usize;
    fn CFStringCreateWithCharacters(alloc: Ref, chars: *const u16, count: isize) -> Ref;
    fn CFStringGetLength(value: Ref) -> isize;
    fn CFStringGetCharacters(value: Ref, range: Range, chars: *mut u16);
    fn CFNumberGetTypeID() -> usize;
    fn CFNumberIsFloatType(value: Ref) -> u8;
    fn CFNumberGetValue(value: Ref, kind: isize, out: *mut i64) -> u8;
    #[cfg(test)]
    fn CFNumberCreate(alloc: Ref, kind: isize, value: *const i64) -> Ref;
}

#[repr(C)]
struct Range {
    location: isize,
    length: isize,
}

struct Owned(Ref);

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: each Owned consumes one non-null Create/Copy result.
        unsafe { CFRelease(self.0) }
    }
}

impl Owned {
    unsafe fn take(value: Ref, operation: &str) -> Result<Self> {
        ensure!(!value.is_null(), "{operation} failed (SC {})", unsafe {
            SCError()
        });
        Ok(Self(value))
    }

    fn string(s: &str) -> Result<Self> {
        let chars: Vec<_> = s.encode_utf16().collect();
        // SAFETY: CF copies the entire supplied UTF-16 slice before returning.
        unsafe {
            Self::take(
                CFStringCreateWithCharacters(null(), chars.as_ptr(), chars.len() as isize),
                "CFString",
            )
        }
    }

    #[cfg(test)]
    fn number(n: i64) -> Result<Self> {
        // SAFETY: SINT64 specifies the exact width and signedness of n.
        unsafe { Self::take(CFNumberCreate(null(), SINT64, &n), "CFNumber") }
    }

    #[cfg(test)]
    fn strings(values: &[String]) -> Result<Self> {
        let strings = values
            .iter()
            .map(|s| Self::string(s))
            .collect::<Result<Vec<_>>>()?;
        let pointers: Vec<_> = strings.iter().map(|s| s.0).collect();
        // SAFETY: the callback table is an opaque static; its address is
        // passed unchanged to CF, which retains each string in the array.
        unsafe {
            Self::take(
                CFArrayCreate(
                    null(),
                    pointers.as_ptr(),
                    pointers.len() as isize,
                    (&raw const kCFTypeArrayCallBacks).cast(),
                ),
                "CFArray",
            )
        }
    }
}

struct Dictionary(Owned);

impl Dictionary {
    fn raw(&self) -> Ref {
        (self.0).0
    }

    // SAFETY: input must be a valid borrowed CF object or null.
    unsafe fn copy(value: Ref) -> Result<Self> {
        unsafe {
            ensure!(
                !value.is_null() && CFGetTypeID(value) == CFDictionaryGetTypeID(),
                "Missing network configuration"
            );
            Ok(Self(Owned::take(
                CFDictionaryCreateMutableCopy(null(), 0, value),
                "Copy configuration",
            )?))
        }
    }

    fn get(&self, key: &str) -> Result<Ref> {
        // SAFETY: dictionary and key are live. Callers consume values before editing.
        Ok(unsafe { CFDictionaryGetValue(self.raw(), Owned::string(key)?.0) })
    }

    fn string(&self, key: &str) -> Result<Option<String>> {
        let value = self.get(key)?;
        if value.is_null() {
            return Ok(None);
        }
        // SAFETY: borrowed from this live dictionary.
        unsafe { Self::decode(value, key).map(Some) }
    }

    unsafe fn decode(value: Ref, key: &str) -> Result<String> {
        // SAFETY: type checked, with a destination sized in UTF-16 code units.
        unsafe {
            ensure!(
                CFGetTypeID(value) == CFStringGetTypeID(),
                "Unexpected type for {key}"
            );
            let length = CFStringGetLength(value);
            ensure!((0..=1024).contains(&length), "Oversized {key}");
            let mut chars = vec![0; length as usize];
            CFStringGetCharacters(
                value,
                Range {
                    location: 0,
                    length,
                },
                chars.as_mut_ptr(),
            );
            Ok(String::from_utf16(&chars)?)
        }
    }

    fn bypass(&self) -> Result<Bypass> {
        let array = self.get("ExceptionsList")?;
        let entries = if array.is_null() {
            None
        } else {
            // SAFETY: array and elements belong to the live plist. Bounds and
            // element type are checked before copying each string.
            unsafe {
                ensure!(
                    CFGetTypeID(array) == CFArrayGetTypeID(),
                    "Invalid proxy exceptions"
                );
                let count = CFArrayGetCount(array);
                ensure!(
                    (0..=1024).contains(&count),
                    "Oversized proxy exceptions list"
                );
                let mut values = Vec::with_capacity(count as usize);
                for index in 0..count {
                    let value = CFArrayGetValueAtIndex(array, index);
                    ensure!(!value.is_null(), "Missing proxy exception");
                    values.push(Self::decode(value, "ExceptionsList")?);
                }
                Some(values)
            }
        };
        Ok(Bypass {
            entries,
            local: self.number("ExcludeSimpleHostnames")?,
        })
    }

    fn pac(&self) -> Result<Pac> {
        Ok(Pac {
            enabled: self.number("ProxyAutoConfigEnable")?,
            url: self.string("ProxyAutoConfigURLString")?,
        })
    }

    fn check_automatic(&self, allow_pac: bool) -> Result<()> {
        for protocol in ["FTP", "RTSP", "Gopher"] {
            ensure!(
                self.number::<u8>(&format!("{protocol}Enable"))?
                    .unwrap_or_default()
                    == 0,
                "Another {protocol} proxy is enabled"
            );
        }
        ensure!(
            self.number::<u8>("ProxyAutoDiscoveryEnable")?
                .unwrap_or_default()
                == 0,
            "Automatic proxy discovery is enabled"
        );
        ensure!(
            self.get("ProxyAutoConfigJavaScript")?.is_null(),
            "Inline PAC script detected"
        );
        if !allow_pac {
            ensure!(
                self.number::<u8>("ProxyAutoConfigEnable")?
                    .unwrap_or_default()
                    == 0,
                "PAC is enabled"
            );
        }
        Ok(())
    }

    #[cfg(test)]
    fn apply(&mut self, changes: Changes) -> Result<()> {
        for (name, change) in PROTOCOLS.into_iter().zip(changes.endpoints) {
            if let Some(endpoint) = change {
                self.edit(name, endpoint)?;
            }
        }
        if let Some(pac) = changes.pac {
            self.set(
                "ProxyAutoConfigEnable",
                pac.enabled.map(|n| Owned::number(n.into())).transpose()?,
            )?;
            self.set(
                "ProxyAutoConfigURLString",
                pac.url.as_deref().map(Owned::string).transpose()?,
            )?;
        }
        if let Some(bypass) = changes.bypass {
            self.set(
                "ExceptionsList",
                bypass.entries.as_deref().map(Owned::strings).transpose()?,
            )?;
            self.set(
                "ExcludeSimpleHostnames",
                bypass.local.map(|n| Owned::number(n.into())).transpose()?,
            )?;
        }
        Ok(())
    }

    fn number<T: TryFrom<i64>>(&self, key: &str) -> Result<Option<T>> {
        let value = self.get(key)?;
        if value.is_null() {
            return Ok(None);
        }
        let mut n = 0;
        // SAFETY: validate type before requesting an exact signed 64-bit copy.
        unsafe {
            ensure!(
                CFGetTypeID(value) == CFNumberGetTypeID()
                    && CFNumberIsFloatType(value) == 0
                    && CFNumberGetValue(value, SINT64, &mut n) != 0,
                "Unexpected number for {key}"
            );
        }
        Ok(Some(T::try_from(n).ok().context("Invalid proxy setting")?))
    }

    #[cfg(test)]
    fn set(&mut self, key: &str, value: Option<Owned>) -> Result<()> {
        let key = Owned::string(key)?;
        // SAFETY: mutable copy of a system property list retains keys and values.
        unsafe {
            match value {
                Some(value) => CFDictionarySetValue(self.raw(), key.0, value.0),
                None => CFDictionaryRemoveValue(self.raw(), key.0),
            }
        }
        Ok(())
    }

    fn status(&self, service: String) -> Result<ProxyStatus> {
        let enabled =
            |key: &str| -> Result<bool> { Ok(self.number::<u8>(key)?.unwrap_or_default() != 0) };
        let mut status = ProxyStatus {
            service,
            pac: enabled("ProxyAutoConfigEnable")?,
            auto_discovery: enabled("ProxyAutoDiscoveryEnable")?,
            ..ProxyStatus::default()
        };
        for name in ["HTTP", "HTTPS", "SOCKS", "FTP", "RTSP", "Gopher"] {
            if enabled(&format!("{name}Enable"))? {
                // Invalid endpoint fields should not hide an active flag.
                let value = self.endpoint(name).ok().flatten();
                status.endpoint(
                    name,
                    value
                        .as_ref()
                        .and_then(|ep| ep.host.as_deref().zip(ep.port)),
                );
            }
        }
        Ok(status)
    }

    fn endpoint(&self, name: &str) -> Result<Option<Endpoint>> {
        for suffix in ["User", "Password", "RequiresPassword"] {
            let key = Owned::string(&format!("{name}{suffix}"))?;
            // SAFETY: both objects are live. Only check key presence.
            if unsafe { CFDictionaryContainsKey(self.raw(), key.0) } != 0 {
                return Ok(None);
            }
        }
        Ok(Some(Endpoint {
            enabled: self.number(&format!("{name}Enable"))?,
            host: self.string(&format!("{name}Proxy"))?,
            port: self.number(&format!("{name}Port"))?,
        }))
    }

    #[cfg(test)]
    fn edit(&mut self, name: &str, endpoint: Endpoint) -> Result<()> {
        self.set(
            &format!("{name}Enable"),
            endpoint
                .enabled
                .map(|n| Owned::number(n.into()))
                .transpose()?,
        )?;
        self.set(
            &format!("{name}Proxy"),
            endpoint.host.as_deref().map(Owned::string).transpose()?,
        )?;
        self.set(
            &format!("{name}Port"),
            endpoint.port.map(|n| Owned::number(n.into())).transpose()?,
        )
    }
}

fn primary_network() -> Result<(String, Dictionary)> {
    for family in ["IPv4", "IPv6"] {
        let key = Owned::string(&format!("State:/Network/Global/{family}"))?;
        // SAFETY: null selects the default store; the Copy result outlives the copy.
        unsafe {
            let value = SCDynamicStoreCopyValue(null(), key.0);
            if !value.is_null() {
                let global = Owned(value);
                let network = Dictionary::copy(global.0)?;
                if let Some(id) = network.string("PrimaryService")? {
                    return Ok((id, network));
                }
            }
        }
    }
    anyhow::bail!("No primary network service")
}

fn primary_service() -> Result<String> {
    Ok(primary_network()?.0)
}

fn service_label(name: Option<&str>, interface: Option<&str>) -> String {
    // Avoid echoing arbitrary custom service names. The BSD interface
    // identifies the active service even when the name cannot be displayed.
    let name = name
        .filter(|s| {
            [
                "Wi-Fi",
                "Ethernet",
                "Thunderbolt Bridge",
                "Bluetooth PAN",
                "USB Ethernet",
                "iPhone USB",
                "VPN",
            ]
            .contains(s)
        })
        .unwrap_or("macOS");
    match interface {
        Some(s)
            if (1..=16).contains(&s.len())
                && s.bytes().all(|b| b.is_ascii_alphanumeric())
                && s.ends_with(|c: char| c.is_ascii_digit()) =>
        {
            format!("{name} ({s})")
        }
        _ => name.to_owned(),
    }
}

pub(super) fn inspect() -> Result<ProxyStatus> {
    let (id, network) = primary_network()?;
    ensure!(
        id.len() <= 128 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'),
        "Invalid primary network service"
    );
    let key = Owned::string(&format!("Setup:/Network/Service/{id}"))?;
    // SAFETY: temporary dynamic store sessions only. No SCPreferences
    // lock, AuthorizationRef or preference write is involved.
    let (name, config) = unsafe {
        let setup = SCDynamicStoreCopyValue(null(), key.0);
        let name = if setup.is_null() {
            None
        } else {
            let service = Owned(setup);
            Dictionary::copy(service.0)?
                .string("UserDefinedName")
                .ok()
                .flatten()
        };
        let proxies = Owned::take(
            SCDynamicStoreCopyProxies(null()),
            "Read current system proxies",
        )?;
        (name, Dictionary::copy(proxies.0)?)
    };
    ensure!(
        primary_service()? == id,
        "Primary network service changed during inspection"
    );
    let interface = network.string("PrimaryInterface")?;
    config.status(service_label(name.as_deref(), interface.as_deref()))
}

fn run_networksetup(args: &[&str]) -> Result<()> {
    let output = Command::new("/usr/sbin/networksetup")
        .args(args)
        .output()
        .context("Run networksetup")?;
    ensure!(
        output.status.success(),
        "networksetup {} failed ({})",
        args.first().copied().unwrap_or_default(),
        output.status
    );
    Ok(())
}

pub(super) struct Preferences;
pub(super) struct Transaction {
    id: String,
    service_name: String,
    config: Dictionary,
}

impl Backend for Preferences {
    type Session = Transaction;

    fn supports_local_bypass(&self) -> bool {
        false
    }

    fn open(&self, service: Option<&str>) -> Result<Option<Transaction>> {
        let name = Owned::string("JetClash")?;
        let id = match service {
            Some(id) => id.to_owned(),
            None => primary_service()?,
        };
        // SAFETY: SCPreferencesCreate opens network preferences read-only
        // without requesting an authorization prompt. Writes go through Apple's
        // entitled /usr/sbin/networksetup helper.
        unsafe {
            let prefs = Owned::take(
                SCPreferencesCreate(null(), name.0, null()),
                "Open network preferences",
            )?;
            let network = SCNetworkServiceCopy(prefs.0, Owned::string(&id)?.0);
            if network.is_null() && service.is_some() {
                // A null lookup alone can also mean an OS error. Verify the
                // saved ID is absent from the same preferences snapshot.
                let all = Owned::take(SCNetworkServiceCopyAll(prefs.0), "List network services")?;
                for index in 0..CFArrayGetCount(all.0) {
                    let item = CFArrayGetValueAtIndex(all.0, index);
                    let key = SCNetworkServiceGetServiceID(item);
                    ensure!(!key.is_null(), "Missing network service ID");
                    ensure!(
                        Dictionary::decode(key, "ServiceID")? != id,
                        "Find network service failed"
                    );
                }
                return Ok(None);
            }
            let network = Owned::take(network, "Find network service")?;
            let raw_name = SCNetworkServiceGetName(network.0);
            ensure!(!raw_name.is_null(), "Missing network service name");
            let service_name = Dictionary::decode(raw_name, "UserDefinedName")?;
            ensure!(!service_name.is_empty(), "Empty network service name");
            let protocol = Owned::take(
                SCNetworkServiceCopyProtocol(network.0, Owned::string("Proxies")?.0),
                "Find proxy protocol",
            )?;
            let config = Dictionary::copy(SCNetworkProtocolGetConfiguration(protocol.0))?;
            if service.is_none() {
                ensure!(
                    SCNetworkServiceGetEnabled(network.0) != 0
                        && SCNetworkProtocolGetEnabled(protocol.0) != 0,
                    "Inactive network service or proxy protocol"
                );
            }
            Ok(Some(Transaction {
                id,
                service_name,
                config,
            }))
        }
    }
}

impl Session for Transaction {
    fn service(&self) -> &str {
        &self.id
    }

    fn read(&self, protocol: &str) -> Result<Option<Endpoint>> {
        self.config.endpoint(protocol)
    }

    fn check_automatic(&self, allow_pac: bool) -> Result<()> {
        self.config.check_automatic(allow_pac)
    }

    fn pac(&self) -> Result<Pac> {
        self.config.pac()
    }

    fn bypass(&self) -> Result<Bypass> {
        Ok(Bypass {
            entries: self.config.bypass()?.entries,
            local: None,
        })
    }

    fn write(&mut self, changes: Changes) -> Result<()> {
        for (name, change) in PROTOCOLS.into_iter().zip(changes.endpoints) {
            let Some(endpoint) = change else {
                continue;
            };
            let (set_cmd, state_cmd) = match name {
                "HTTP" => ("-setwebproxy", "-setwebproxystate"),
                "HTTPS" => ("-setsecurewebproxy", "-setsecurewebproxystate"),
                "SOCKS" => ("-setsocksfirewallproxy", "-setsocksfirewallproxystate"),
                _ => anyhow::bail!("Unsupported proxy protocol: {name}"),
            };
            if endpoint.enabled.unwrap_or_default() != 0 {
                let host = endpoint.host.as_deref().context("Missing proxy host")?;
                let port = endpoint.port.context("Missing proxy port")?.to_string();
                run_networksetup(&[set_cmd, &self.service_name, host, &port, "off"])?;
            } else {
                let current = self.config.endpoint(name).ok().flatten();
                if let (Some(host), Some(port)) = (
                    endpoint.host.as_deref().filter(|h| !h.is_empty()),
                    endpoint.port.filter(|&p| p != 0),
                ) && current
                    .as_ref()
                    .is_none_or(|c| c.host.as_deref() != Some(host) || c.port != Some(port))
                {
                    let port_str = port.to_string();
                    run_networksetup(&[set_cmd, &self.service_name, host, &port_str, "off"])?;
                }
                run_networksetup(&[state_cmd, &self.service_name, "off"])?;
            }
        }
        if let Some(pac) = changes.pac {
            if pac.enabled.unwrap_or_default() != 0 {
                let url = pac.url.as_deref().context("Missing PAC URL")?;
                run_networksetup(&["-setautoproxyurl", &self.service_name, url])?;
            } else {
                let current = self.config.pac().ok();
                if let Some(url) = pac.url.as_deref().filter(|u| !u.is_empty())
                    && current.as_ref().and_then(|c| c.url.as_deref()) != Some(url)
                {
                    run_networksetup(&["-setautoproxyurl", &self.service_name, url])?;
                }
                run_networksetup(&["-setautoproxystate", &self.service_name, "off"])?;
            }
        }
        if let Some(bypass) = changes.bypass {
            let mut args = vec!["-setproxybypassdomains", self.service_name.as_str()];
            let entries = bypass.entries.as_deref().unwrap_or(&[]);
            if entries.is_empty() {
                args.push("Empty");
            } else {
                args.extend(entries.iter().map(String::as_str));
            }
            run_networksetup(&args)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    unsafe extern "C" {
        fn CFDataCreate(allocator: Ref, bytes: *const u8, length: isize) -> Ref;
        fn CFPropertyListCreateWithData(
            allocator: Ref,
            data: Ref,
            options: usize,
            format: Ref,
            error: Ref,
        ) -> Ref;
    }

    fn fixture() -> Dictionary {
        let xml = br#"<plist version="1.0"><dict>
            <key>HTTPEnable</key><integer>0</integer>
            <key>HTTPPort</key><integer>9090</integer>
            <key>HTTPProxy</key><string>old.example</string>
            <key>ExcludeSimpleHostnames</key><integer>1</integer>
            <key>SOCKSUser</key><string>fixture</string>
        </dict></plist>"#;
        // SAFETY: parse a static byte array into an isolated in-memory plist.
        unsafe {
            let data = Owned::take(
                CFDataCreate(null(), xml.as_ptr(), xml.len() as isize),
                "data",
            )
            .unwrap();
            let plist = Owned::take(
                CFPropertyListCreateWithData(null(), data.0, 0, null(), null()),
                "plist",
            )
            .unwrap();
            Dictionary::copy(plist.0).unwrap()
        }
    }

    #[test]
    fn inspect_fixture_reports_flags_without_exposing_private_fields() {
        let mut dict = fixture();
        let empty = dict.status("macOS".into()).unwrap();
        assert!(!empty.manual && !empty.pac && !empty.auto_discovery && empty.endpoints.is_empty());
        for key in [
            "HTTPEnable",
            "HTTPSEnable",
            "SOCKSEnable",
            "ProxyAutoConfigEnable",
            "ProxyAutoDiscoveryEnable",
        ] {
            dict.set(key, Some(Owned::number(1).unwrap())).unwrap();
        }
        dict.set(
            "HTTPSProxy",
            Some(Owned::string("private:secret@proxy.test").unwrap()),
        )
        .unwrap();
        dict.set("HTTPSPort", Some(Owned::number(1234).unwrap()))
            .unwrap();
        dict.set("SOCKSProxy", Some(Owned::string("hidden.test").unwrap()))
            .unwrap();
        dict.set("SOCKSPort", Some(Owned::number(1080).unwrap()))
            .unwrap();
        dict.set(
            "ProxyAutoConfigURLString",
            Some(Owned::string("http://127.0.0.1:80/token").unwrap()),
        )
        .unwrap();
        let status = dict
            .status(service_label(Some("Wi-Fi"), Some("en0")))
            .unwrap();
        assert_eq!(status.service, "Wi-Fi (en0)");
        assert!(status.manual && status.pac && status.auto_discovery);
        assert_eq!(
            status.endpoints,
            ["HTTP old.example:9090", "HTTPS", "SOCKS"]
        );
        for secret in ["private", "secret", "hidden", "token", "fixture"] {
            assert!(!format!("{status:?}").contains(secret));
        }
        assert_eq!(
            service_label(Some("private@host"), Some("utun2")),
            "macOS (utun2)"
        );
        assert_eq!(dict.number::<u16>("HTTPPort").unwrap(), Some(9090));
    }

    #[test]
    fn plist_edits_are_scoped_and_reversible() {
        let mut dict = fixture();
        let old = dict.endpoint("HTTP").unwrap().unwrap();
        assert_eq!(old.enabled, Some(0));
        assert_eq!(old.host.as_deref(), Some("old.example"));
        assert_eq!(old.port, Some(9090));
        assert_eq!(dict.endpoint("HTTPS").unwrap(), Some(Endpoint::default()));
        let target = Endpoint {
            enabled: Some(1),
            host: Some("127.0.0.1".into()),
            port: Some(65535),
        };
        for protocol in ["HTTP", "HTTPS"] {
            dict.edit(protocol, target.clone()).unwrap();
            assert_eq!(dict.endpoint(protocol).unwrap().as_ref(), Some(&target));
        }
        dict.edit("HTTP", old.clone()).unwrap();
        dict.edit("HTTPS", Endpoint::default()).unwrap();
        assert_eq!(dict.endpoint("HTTP").unwrap(), Some(old));
        assert_eq!(dict.endpoint("HTTPS").unwrap(), Some(Endpoint::default()));
        assert_eq!(dict.endpoint("SOCKS").unwrap(), None);
        assert_eq!(
            dict.number::<u8>("ExcludeSimpleHostnames").unwrap(),
            Some(1)
        );
    }

    #[test]
    fn pac_and_exceptions_round_trip_in_memory() {
        let mut dict = fixture();
        let initial = dict.bypass().unwrap();
        let bypass = Bypass {
            entries: Some(vec!["*.example".into(), "10.0.0.0/8".into(), "::1".into()]),
            local: Some(0),
        };
        dict.apply(Changes {
            bypass: Some(bypass.clone()),
            ..Changes::default()
        })
        .unwrap();
        assert_eq!(dict.bypass().unwrap(), bypass);
        dict.apply(Changes {
            bypass: Some(initial.clone()),
            ..Changes::default()
        })
        .unwrap();
        assert_eq!(dict.bypass().unwrap(), initial);
        let pac = Pac {
            enabled: Some(1),
            url: Some("http://127.0.0.1:8000/token/rules.pac".into()),
        };
        dict.apply(Changes {
            pac: Some(pac.clone()),
            ..Changes::default()
        })
        .unwrap();
        assert!(dict.pac().unwrap() == pac);
        assert!(dict.check_automatic(false).is_err());
        dict.check_automatic(true).unwrap();
        dict.apply(Changes {
            pac: Some(Pac::default()),
            ..Changes::default()
        })
        .unwrap();
        assert!(dict.pac().unwrap() == Pac::default());
        dict.set("ProxyAutoDiscoveryEnable", Some(Owned::number(1).unwrap()))
            .unwrap();
        assert!(dict.check_automatic(true).is_err());
        assert!(dict.check_automatic(false).is_err());
    }

    #[test]
    fn allowing_loopback_pac_never_allows_inline_discovery_or_other_protocols() {
        let mut dict = fixture();
        for key in [
            "FTPEnable",
            "RTSPEnable",
            "GopherEnable",
            "ProxyAutoDiscoveryEnable",
            "ProxyAutoConfigJavaScript",
        ] {
            dict.set(key, Some(Owned::number(1).unwrap())).unwrap();
            assert!(dict.check_automatic(true).is_err(), "{key}");
            assert!(dict.check_automatic(false).is_err(), "{key}");
            dict.set(key, None).unwrap();
        }
        for key in ["HTTPUser", "HTTPPassword", "HTTPRequiresPassword"] {
            dict.set(key, Some(Owned::number(1).unwrap())).unwrap();
            assert!(dict.endpoint("HTTP").unwrap().is_none());
            dict.set(key, None).unwrap();
        }
    }

    #[test]
    fn rejects_mistyped_or_out_of_range_plist_fields() {
        let mut dict = fixture();
        for bad in [
            Owned::string("7890").unwrap(),
            Owned::number(-1).unwrap(),
            Owned::number(65536).unwrap(),
        ] {
            dict.set("HTTPPort", Some(bad)).unwrap();
            assert!(dict.endpoint("HTTP").is_err());
        }
    }
}
