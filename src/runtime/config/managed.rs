//! Validate the effective device settings before interrupting a working proxy.
#[cfg(any(target_os = "linux", test))]
use super::json;
use super::{Network, Value, has_advanced_inbound, network_section};
use anyhow::{Context, Result, ensure};
use jetclash_tun::Options;
use std::net::{IpAddr, SocketAddr};

const SETTINGS: &str = msgid!(
    "Restore automatic TUN routing, automatic interface selection and the default DNS interception settings."
);
const UPLINK: &str =
    msgid!("Clear custom outbound interfaces or routing marks before enabling TUN.");
const DNS: &str = msgid!("Use independent upstream DNS servers and the default Fake IP ranges.");
#[cfg(target_os = "linux")]
const MTU: &str = msgid!("Leave TUN MTU blank or enter 0 or 1280–9000.");

/// Also used by the editor so an unsupported policy never appears to be
/// active. Preserve the original document, including any inactive siblings.
#[cfg(target_os = "linux")]
pub fn tun_options(net: &Network) -> Result<Options> {
    let (tun, _) = network_section(&net.tun_yaml, "tun")?;
    let mut mtu = 1500;
    for (name, value) in tun {
        let accepted = match name.as_str() {
            "enable" | "stack" => true, // always supplied by JetClash
            "mtu" => {
                let n = value.as_u64().context(MTU)?;
                ensure!(n == 0 || (1280..=9000).contains(&n), MTU);
                if n != 0 {
                    mtu = u16::try_from(n)?;
                }
                true
            }
            "device" => value == "",
            "auto-route" | "auto-detect-interface" => value == true,
            "auto-redirect" | "strict-route" | "gso" | "recvmsgx" | "sendmsgx" => value == false,
            "dns-hijack" => value == json!(["any:53"]),
            "route-exclude-address" => value.as_array().is_some_and(Vec::is_empty),
            _ => false,
        };
        ensure!(accepted, SETTINGS);
    }
    Ok(Options {
        ipv6: net.ipv6,
        mtu,
    })
}

#[cfg(any(target_os = "macos", windows))]
pub(in crate::runtime) fn adapter(net: &Network) -> Result<jetclash_tun::hosted::Adapter> {
    let (section, _) = network_section(&net.tun_yaml, "tun")?;
    jetclash_tun::hosted::Adapter::settings(section.into(), &net.tun_stack)
}

#[cfg(any(target_os = "macos", windows))]
pub fn tun_options(net: &Network) -> Result<Options> {
    Ok(Options {
        ipv6: net.ipv6,
        mtu: adapter(net)?.mtu,
    })
}

// Once the system resolver points into TUN, sending upstream lookups back
// through it can cause a DNS loop. Check only resolver values, never hosts or
// domain filters. Nothing from this document appears in a diagnostic.
fn independent(value: &Value, listener: Option<SocketAddr>) -> bool {
    match value {
        Value::Array(list) => list.iter().all(|v| independent(v, listener)),
        Value::Object(map) => map.values().all(|v| independent(v, listener)),
        Value::String(address) => {
            let address = address.trim().to_ascii_lowercase();
            let base = address.split('#').next().unwrap_or_default();
            let (scheme, rest) = base.split_once("://").unwrap_or(("udp", base));
            if matches!(scheme, "system" | "dhcp") {
                return false;
            }
            let default_port = match scheme {
                "tls" | "quic" => 853,
                "https" => 443,
                "http" => 80,
                _ => 53,
            };
            let authority = rest.split(['/', '?']).next().unwrap_or_default();
            let (ip, port) = if let Ok(ip) = authority.parse::<IpAddr>() {
                (ip, default_port)
            } else {
                // Parse only; do not resolve host names during validation.
                let Ok(url) = url::Url::parse(&format!("http://{authority}")) else {
                    return false;
                };
                let ip = match url.host() {
                    Some(url::Host::Ipv4(ip)) => IpAddr::V4(ip),
                    Some(url::Host::Ipv6(ip)) => IpAddr::V6(ip),
                    Some(url::Host::Domain(name)) => {
                        return !matches!(name.trim_end_matches('.'), "system" | "localhost");
                    }
                    None => return false,
                };
                (ip, url.port().unwrap_or(default_port))
            };
            let ip = ip.to_canonical();
            if ip.is_unspecified() || listener == Some(SocketAddr::new(ip, port)) {
                return false;
            }
            match ip {
                IpAddr::V4(ip) => !matches!(ip.octets(), [127, 0, 0, 53 | 54] | [198, 18, _, _]),
                IpAddr::V6(ip) => ip.segments()[..4] != [0xfdfe, 0xdcba, 0x9876, 0],
            }
        }
        _ => false,
    }
}

// A per-node or group setting takes precedence over the physical interface
// selected for the session. Check inline payloads and provider overrides too.
fn inherits_uplink(value: &Value) -> bool {
    match value {
        Value::Array(list) => list.iter().all(inherits_uplink),
        Value::Object(map) => map.iter().all(|(key, value)| {
            !matches!(
                key.to_ascii_lowercase().replace('_', "-").as_str(),
                "interface-name" | "routing-mark"
            ) && inherits_uplink(value)
        }),
        _ => true,
    }
}

pub(in crate::runtime) fn bind_tun(
    document: &mut Value,
    net: &Network,
    device: &str,
    uplink: &str,
    options: Options,
) -> Result<()> {
    ensure!(net.tun && tun_options(net)? == options, SETTINGS);
    let map = document.as_object_mut().context(SETTINGS)?;
    ensure!(!has_advanced_inbound(map), SETTINGS);
    ensure!(
        map.iter().all(|(key, value)| {
            match key.to_ascii_lowercase().as_str() {
                "interface-name" => key == "interface-name" && (value == "" || value == uplink),
                "routing-mark" | "iptables" | "tunnels" => false,
                "proxies" | "proxy-groups" | "proxy-providers" => inherits_uplink(value),
                "dns" | "tun" | "ipv6" => key.bytes().all(|b| !b.is_ascii_uppercase()),
                _ => true,
            }
        }),
        UPLINK
    );
    let listener = super::dns_listener(map)?;
    let dns = map
        .get_mut("dns")
        .and_then(Value::as_object_mut)
        .context(DNS)?;
    for (key, value) in dns.iter() {
        match key.to_ascii_lowercase().as_str() {
            "fake-ip-range" => ensure!(
                key == "fake-ip-range"
                    && matches!(value.as_str(), Some("198.18.0.1/16" | "198.18.0.1/15")),
                DNS
            ),
            "fake-ip-range6" => ensure!(
                key == "fake-ip-range6" && value == "fdfe:dcba:9876::1/64",
                DNS
            ),
            "nameserver"
            | "default-nameserver"
            | "fallback"
            | "proxy-server-nameserver"
            | "direct-nameserver"
            | "nameserver-policy"
            | "proxy-server-nameserver-policy" => {
                ensure!(independent(value, listener), DNS);
            }
            _ => {}
        }
    }
    // Mihomo derives its IPv4 adapter address from dns.fake-ip-range, even
    // in redir-host mode. Never let a provider move the helper's network.
    dns.insert("fake-ip-range".into(), "198.18.0.1/16".into());
    if options.ipv6 {
        dns.insert("fake-ip-range6".into(), "fdfe:dcba:9876::1/64".into());
    } else {
        dns.shift_remove("fake-ip-range6");
        dns.insert("ipv6".into(), false.into());
    }
    #[cfg(any(target_os = "macos", windows))]
    {
        let mut adapter = adapter(net)?;
        ensure!(
            adapter.device.is_empty() || adapter.device == device,
            SETTINGS
        );
        adapter.device = device.to_owned();
        ensure!(uplink.is_empty(), UPLINK);
        for key in [
            "external-controller",
            "secret",
            "external-controller-cors",
            "interface-name",
        ] {
            map.shift_remove(key);
        }
        map.insert("tun".into(), adapter.render(options.ipv6));
    }
    #[cfg(target_os = "linux")]
    {
        map.insert("interface-name".into(), uplink.into());
        let mut tun = json!({
            "enable": true, "device": device, "file-descriptor": crate::watchdog::DEVICE_FD,
            "stack": net.tun_stack.to_ascii_lowercase(), "mtu": options.mtu,
            "dns-mode": "disabled", "dns-hijack": ["any:53"],
            "auto-route": false, "auto-redirect": false, "auto-detect-interface": false,
            "gso": false, "recvmsgx": false, "sendmsgx": false
        });
        if options.ipv6 {
            tun["inet6-address"] = json!(["fdfe:dcba:9876::1/126"]);
        }
        map.insert("tun".into(), tun);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        data::State,
        runtime::config::{Endpoints, compile},
    };

    fn compile_tun(state: &State) -> Result<Value> {
        let ep = Endpoints {
            mixed: 18080,
            controller: 18081,
            secret: "test".into(),
        };
        let mut doc = compile(state, state.active(), &ep)?;
        let net = &state.network;
        let uplink = if cfg!(target_os = "linux") { "en2" } else { "" };
        bind_tun(&mut doc, net, "utun24", uplink, tun_options(net)?)?;
        Ok(doc)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn service_policy_and_once_only_fd_replace_provider_settings() -> Result<()> {
        for ipv6 in [true, false] {
            let mut state = State::default();
            state.network.tun = true;
            state.network.ipv6 = ipv6;
            state.profiles[0].yaml = "tun: {enable: true, file-descriptor: 99, device: fake, auto-redirect: true}\ndns: {enhanced-mode: redir-host, nameserver: [192.0.2.53]}\nrules: ['MATCH,REJECT']".into();
            let before = state.network.clone();
            let doc = compile_tun(&state)?;
            assert_eq!(doc["interface-name"], "en2");
            let tun = &doc["tun"];
            assert_eq!(tun["file-descriptor"], 3);
            assert_eq!(tun["device"], "utun24");
            assert_eq!(tun["stack"], before.tun_stack);
            assert_eq!(tun["mtu"], 1500);
            assert_eq!(tun["dns-mode"], "disabled");
            assert_eq!(tun["dns-hijack"], json!(["any:53"]));
            for key in [
                "auto-route",
                "auto-redirect",
                "auto-detect-interface",
                "gso",
                "recvmsgx",
                "sendmsgx",
            ] {
                assert_eq!(tun[key], false, "{key}");
            }
            assert_eq!(doc["dns"]["enhanced-mode"], "redir-host");
            assert_eq!(doc["dns"]["nameserver"], json!(["192.0.2.53"]));
            assert_eq!(doc["dns"]["fake-ip-range"], "198.18.0.1/16");
            assert_eq!(doc["dns"]["ipv6"], ipv6);
            assert_eq!(doc["dns"].get("fake-ip-range6").is_some(), ipv6);
            assert_eq!(tun.get("inet6-address").is_some(), ipv6);
            assert!(state.network == before);
        }
        Ok(())
    }

    #[cfg(any(target_os = "macos", windows))]
    #[test]
    fn native_tun_replaces_profile_settings_and_never_exports_a_controller() -> Result<()> {
        for ipv6 in [true, false] {
            let mut state = State::default();
            state.network.tun = true;
            state.network.ipv6 = ipv6;
            state.network.tun_yaml =
                "strict-route: true\nroute-exclude-address: [192.0.2.0/24]".into();
            state.profiles[0].yaml = "tun: {enable: true, file-descriptor: 99, device: fake}\ndns: {enhanced-mode: redir-host, nameserver: [192.0.2.53]}\nrules: ['MATCH,REJECT']".into();
            let doc = compile_tun(&state)?;
            let policy = jetclash_tun::hosted::Policy::check(&doc)?;
            assert_eq!(policy.ipv6, ipv6);
            assert_eq!(doc["tun"]["device"], "utun24");
            assert_eq!(doc["tun"]["dns-mode"], "hijack");
            assert_eq!(doc["tun"]["route-exclude-address"], json!(["192.0.2.0/24"]));
            assert!(doc["tun"].get("file-descriptor").is_none());
            assert!(doc.get("external-controller").is_none() && doc.get("secret").is_none());
        }
        Ok(())
    }

    #[test]
    fn only_known_device_settings_can_reach_prepare() -> Result<()> {
        let mut net = Network::default();
        for (requested, mtu) in [(0, 1500), (1280, 1280), (9000, 9000)] {
            net.tun_yaml = format!("note: inactive\ntun: {{mtu: {requested}}}");
            assert_eq!(tun_options(&net)?.mtu, mtu);
        }
        for invalid in [
            "mtu: 1279",
            "mtu: 9001",
            "mtu: true",
            "mtu: '1500'",
            "device: ../test",
            "dns-hijack: ['bad:53']",
            "auto-redirect: true",
            "file-descriptor: 3",
            "gso: true",
            "route-exclude-address: [192.0.2.1/24]",
            "private-option: private-value",
        ] {
            net.tun_yaml = invalid.into();
            let error = tun_options(&net).unwrap_err();
            assert!(!format!("{error:#}").contains("private-value"));
        }
        Ok(())
    }

    #[test]
    fn tun_normalizes_standard_rfc2544_fake_ip_15_and_stripped_self_dns() -> Result<()> {
        let mut state = State::default();
        state.network.tun = true;
        state.profiles[0].yaml = r#"
clash-for-android:
  append-system-dns: false
cfw-bypass:
  - localhost
geo-update-interval: 24
p: &p
  type: socks5
  server: 192.0.2.10
  port: 1080
dns:
  enable: true
  ipv6: false
  listen: 127.0.0.1:1053
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/15
  nameserver:
    - 119.29.29.29
    - https://dns.alidns.com/dns-query
  proxy-server-nameserver:
    - udp://127.0.0.1:1053
proxies:
  - <<: *p
    name: HK
rules: ['MATCH,REJECT']
"#
        .into();
        let doc = compile_tun(&state)?;
        #[cfg(any(target_os = "macos", windows))]
        jetclash_tun::hosted::Policy::check(&doc)?;
        assert!(doc.get("clash-for-android").is_none());
        assert!(doc.get("cfw-bypass").is_none());
        assert!(doc.get("geo-update-interval").is_none());
        assert!(doc.get("p").is_none());
        assert_eq!(doc["proxies"][0]["name"], "HK");
        assert_eq!(doc["dns"]["fake-ip-range"], "198.18.0.1/16");
        assert!(doc["dns"].get("listen").is_none());
        assert!(doc["dns"].get("proxy-server-nameserver").is_none());
        assert_eq!(
            doc["dns"]["nameserver"],
            json!(["119.29.29.29", "https://dns.alidns.com/dns-query"])
        );
        Ok(())
    }

    #[test]
    fn reject_recursive_resolvers_and_outbound_overrides_before_replacing_a_core() {
        let mut state = State::default();
        state.network.tun = true;
        for yaml in [
            "dns: {nameserver: [system]}",
            "dns: {default-nameserver: [dhcp://en0]}",
            "dns: {direct-nameserver: ['127.0.0.53:53#private']}",
            "dns: {fallback: ['udp://198.18.0.2:53']}",
            "dns: {nameserver-policy: {'+.example': 'system://'}}",
            "dns: {nameserver: ['udp://[::ffff:127.0.0.53]:53']}",
            "dns: {nameserver: ['[fdfe:dcba:9876::2]:53']}",
            "dns: {nameserver: ['127.0.0.1:15453'], listen: '127.0.0.1:15453'}",
            "dns: {fake-ip-range: 192.0.2.1/24}",
            "dns: {fake-ip-range6: '2001:db8::1/64'}",
            "interface-name: utun24",
            "routing-mark: 100",
            "listeners: []",
            "proxies: [{name: private, type: direct, interface-name: utun24}]",
            "proxies: [{name: private, type: direct, Interface_Name: utun24}]",
            "proxies: [{name: private, type: direct, ROUTING_MARK: 3}]",
            "proxy-groups: [{name: private, type: select, proxies: [DIRECT], routing-mark: 11}]",
            "proxy-providers: {private: {override: {interface-name: utun24}}}",
        ] {
            state.network.extra_yaml = yaml.into();
            let result = compile_tun(&state);
            assert!(result.is_err(), "accepted {yaml}");
            assert!(!format!("{:#}", result.unwrap_err()).contains("private"));
        }
    }
}
