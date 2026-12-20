//! Passive checks for the local child's DNS sockets. No probe binds or queries
//! during startup: either could race the two asynchronous Mihomo listeners.
use std::net::SocketAddr;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Listener {
    pub(super) address: SocketAddr,
    routing_mark: i64,
}

impl Listener {
    pub(super) fn from_config(
        map: &serde_json::Map<String, serde_json::Value>,
    ) -> anyhow::Result<Option<Self>> {
        let Some(dns) = map.get("dns").filter(|dns| dns["enable"] == true) else {
            return Ok(None);
        };
        let Some(address) = super::config::dns_listener(map)? else {
            return Ok(None);
        };
        let routing_mark = match dns.get("listen-routing-mark") {
            None | Some(serde_json::Value::Null) => 0,
            Some(value) => value
                .as_i64()
                .ok_or_else(|| anyhow::anyhow!("Invalid dns.listen-routing-mark"))?,
        };
        Ok(Some(Self {
            address,
            routing_mark,
        }))
    }
}

#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "linux")]
pub(super) fn owns(pid: u32, address: SocketAddr) -> bool {
    linux::owns(pid, address)
}

#[cfg(windows)]
pub(super) fn owns(pid: u32, address: SocketAddr) -> bool {
    windows::owns(pid, address)
}

#[cfg(target_os = "macos")]
pub(super) fn owns(pid: u32, address: SocketAddr) -> bool {
    unsafe extern "C" {
        fn jetclash_owns_dns(pid: i32, ip: *const u8, size: usize, port: u16) -> i32;
    }
    let Ok(pid) = i32::try_from(pid) else {
        return false;
    };
    // SAFETY: The SDK shim reads exactly the octets passed here, synchronously.
    let check =
        |ip: &[u8]| unsafe { jetclash_owns_dns(pid, ip.as_ptr(), ip.len(), address.port()) == 1 };
    match address {
        SocketAddr::V4(v4) => check(&v4.ip().octets()),
        SocketAddr::V6(v6) => v6.scope_id() == 0 && check(&v6.ip().octets()),
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
pub(super) fn owns(_: u32, _: SocketAddr) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture_ports::FixturePorts;
    use std::{
        io::Read,
        net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket},
        process::{Command, Stdio},
        time::{Duration, Instant},
    };

    #[test]
    fn effective_listener_reserves_its_port_and_tracks_socket_options() -> anyhow::Result<()> {
        use super::super::{Endpoints, State, config};
        let mut state = State::default();
        state.profiles[0].yaml =
            "dns: {listen: '127.0.0.1:1053', listen-routing-mark: 99}\nrules: ['MATCH,DIRECT']"
                .into();
        let compile = |s: &State, port: Option<u16>| {
            let (doc, _) = config::compile_with_endpoints(s, s.active(), |dns| {
                assert_eq!(dns, port);
                Ok(Endpoints {
                    mixed: 9001,
                    controller: 9002,
                    secret: String::new(),
                })
            })?;
            Listener::from_config(doc.as_object().unwrap())
        };
        assert!(compile(&state, None)?.is_none());
        state.network.extra_yaml =
            "dns: {enable: true, listen: '127.0.0.1:1054', listen-routing-mark: 10}".into();
        let advanced = compile(&state, Some(1054))?.unwrap();
        assert_eq!(advanced.routing_mark, 10);
        state.network.dns_enabled = true;
        state.network.dns_yaml = "listen: 127.0.0.1:1055".into();
        let first = compile(&state, Some(1055))?.unwrap();
        assert_eq!(first.routing_mark, 0);
        state.network.extra_yaml.clear();
        assert!(compile(&state, Some(1055))? == Some(first));
        state.network.dns_yaml.push_str("\nlisten-routing-mark: 11");
        let changed = compile(&state, Some(1055))?.unwrap();
        assert_eq!(changed.address, first.address);
        assert!(first != changed);
        state.network.dns_yaml.push_str("\nipv6: true");
        assert!(compile(&state, Some(1055))? == Some(changed));
        Ok(())
    }

    #[test]
    fn requires_both_transports_on_the_exact_address() -> anyhow::Result<()> {
        let pid = std::process::id();
        let mut ports = FixturePorts::default();
        for ip in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ] {
            let (tcp, udp, _) = ports.pair(ip)?;
            let address = tcp.local_addr()?;
            assert!(owns(pid, address));
            assert!(!owns(pid, SocketAddr::new(ip, 0)));
            drop(tcp);
            assert!(!owns(pid, address));
            drop(udp);
            let (tcp, udp, _) = ports.pair(ip)?;
            drop(udp);
            assert!(!owns(pid, tcp.local_addr()?));
        }
        Ok(())
    }

    #[test]
    fn sockets_split_between_processes_do_not_confirm_readiness() -> anyhow::Result<()> {
        const ENDPOINT: &str = "JETCLASH_TEST_DNS_SPLIT";
        if let Ok(value) = std::env::var(ENDPOINT) {
            let port = value.parse::<u16>()?;
            let _udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, port))?;
            std::fs::File::create_new("ready")?;
            std::io::stdin().read_exact(&mut [0])?;
            return Ok(());
        }
        let dir = tempfile::tempdir()?;
        let ready = dir.path().join("ready");
        let mut ports = FixturePorts::default();
        let (tcp, udp, port) = ports.pair(Ipv4Addr::LOCALHOST)?;
        let address = tcp.local_addr()?;
        drop(udp);
        let mut child = Command::new(std::env::current_exe()?)
            .arg("sockets_split_between_processes_do_not_confirm_readiness")
            .env(ENDPOINT, port.to_string())
            .current_dir(dir.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()?;
        let start = Instant::now();
        while !ready.exists() && start.elapsed() < Duration::from_secs(8) {
            assert!(child.try_wait()?.is_none());
            std::thread::sleep(Duration::from_millis(10));
        }
        let split =
            ready.exists() && !owns(std::process::id(), address) && !owns(child.id(), address);
        std::io::Write::write_all(&mut child.stdin.take().unwrap(), &[1])?;
        assert!(child.wait()?.success());
        assert!(split);
        let _udp = UdpSocket::bind(address)?;
        assert!(owns(std::process::id(), address));
        Ok(())
    }

    #[test]
    #[ignore = "requires bundled stable Mihomo and isolated IPv4/IPv6 listeners"]
    fn listener_changes_replace_the_child_and_failed_saves_restore_both_sockets()
    -> anyhow::Result<()> {
        use super::super::{Mihomo, State};
        use std::net::TcpListener;

        crate::watchdog::libtest_entry()?;
        let dir = tempfile::tempdir()?;
        let mut core = Mihomo::new(&dir.path().canonicalize()?);
        let mut ports = FixturePorts::default();
        let mut state = State::default();
        let (v4, udp4, _) = ports.pair(Ipv4Addr::LOCALHOST)?;
        let (v6, udp6, _) = ports.pair(Ipv6Addr::LOCALHOST)?;
        let first = v4.local_addr()?;
        let second = v6.local_addr()?;
        state.network.mixed_port = ports.pair(Ipv4Addr::LOCALHOST)?.2;
        state.network.dns_enabled = true;
        state.network.dns_yaml = format!("listen: '{first}'\nnameserver: [127.0.0.1]\n");
        core.apply(&state, false, || Ok(()))?;
        assert!(!core.status().running);
        assert!(core.start(&state).is_err());
        assert!(!core.status().running);
        drop((v4, udp4));
        core.start(&state)?;
        let initial = core.status();
        assert!(owns(initial.pid.unwrap(), first));
        // Resolver-only changes retain the verified listener and process.
        state.network.dns_yaml.push_str("ipv6: false\n");
        core.apply(&state, false, || Ok(()))?;
        assert_eq!(core.status().instance, initial.instance);
        assert!(owns(initial.pid.unwrap(), first));

        state.network.dns_yaml = format!("listen: '{second}'\nnameserver: [127.0.0.1]\n");
        assert!(core.apply(&state, false, || panic!("occupied")).is_err());
        assert_eq!(core.status().instance, initial.instance);
        drop((v6, udp6));
        let failure = core.apply(&state, false, || anyhow::bail!("synthetic save failure"));
        assert!(format!("{:#}", failure.unwrap_err()).contains("synthetic save failure"));
        let restored = core.status();
        assert_ne!(restored.instance, initial.instance);
        assert!(owns(restored.pid.unwrap(), first));
        assert!(core.api()?.version().is_ok());
        drop((TcpListener::bind(second)?, UdpSocket::bind(second)?));

        core.apply(&state, false, || Ok(()))?;
        let changed = core.status();
        assert_ne!(changed.instance, restored.instance);
        assert!(owns(changed.pid.unwrap(), second));
        let _reserve = (TcpListener::bind(first)?, UdpSocket::bind(first)?);
        state.network.dns_enabled = false;
        core.apply(&state, false, || Ok(()))?;
        assert_ne!(core.status().instance, changed.instance);
        let _released = (TcpListener::bind(second)?, UdpSocket::bind(second)?);
        core.stop()
    }
}
