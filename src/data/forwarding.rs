//! Local-only forwarding. Neither a subscription nor a restored backup can
//! enable a listener through this settings model.
use super::*;
use std::net::IpAddr;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ForwardProtocol {
    Tcp,
    Udp,
    Both,
}

impl ForwardProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Both => "tcp/udp",
        }
    }

    pub(crate) fn transports(self) -> &'static [&'static str] {
        match self {
            Self::Tcp => &["tcp"],
            Self::Udp => &["udp"],
            Self::Both => &["tcp", "udp"],
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortForward {
    #[serde(default)]
    pub enabled: bool,
    pub protocol: ForwardProtocol,
    pub local_port: u16,
    pub target_host: String,
    pub target_port: u16,
    #[serde(default)]
    pub proxy: String,
}

impl PortForward {
    /// Validate without any DNS lookup. The returned name is also used in
    /// confirmation prompts, including brackets around IPv6 addresses.
    pub(crate) fn host(&self) -> Result<String> {
        const INVALID: &str = "目标主机无效。 · Invalid target host.";
        let host = crate::system_proxy::display_host(&self.target_host).context(INVALID)?;
        if let Some(ip) = literal_ip(&host) {
            ensure!(
                !ip.is_unspecified()
                    && !ip.is_multicast()
                    && !matches!(ip, IpAddr::V4(v4) if v4.is_broadcast()),
                INVALID
            );
        } else {
            // These are transport commands in Mihomo's stream listener, not
            // application destinations. A forward must have one fixed target.
            ensure!(
                !matches!(
                    host.trim_end_matches('.').to_ascii_lowercase().as_str(),
                    "v1.mux.cool"
                        | "sp.mux.sing-box.arpa"
                        | "sp.packet-addr.v2fly.arpa"
                        | "sp.udp-over-tcp.arpa"
                        | "sp.v2.udp-over-tcp.arpa"
                ),
                INVALID
            );
        }
        Ok(host)
    }

    pub fn destination(&self) -> Result<String> {
        Ok(format!("{}:{}", self.host()?, self.target_port))
    }

    pub(crate) fn local_target(&self) -> bool {
        self.target_host
            .trim_end_matches('.')
            .eq_ignore_ascii_case("localhost")
            || literal_ip(&self.target_host).is_some_and(|ip| ip.is_loopback())
    }
}

fn literal_ip(host: &str) -> Option<IpAddr> {
    host.trim_matches(['[', ']'])
        .trim_end_matches('.')
        .parse::<IpAddr>()
        .ok()
        .map(|ip| ip.to_canonical())
}

impl Network {
    pub(crate) fn active_forwards(&self) -> impl Iterator<Item = &PortForward> {
        self.forwards.iter().filter(|item| item.enabled)
    }

    pub(crate) fn check_forward_targets(&self, extra: &[u16]) -> Result<()> {
        self.check_forward_targets_with_hosts(extra, |_| false)
    }

    pub(crate) fn check_forward_targets_with_hosts(
        &self,
        extra: &[u16],
        mut maps_to_local: impl FnMut(&str) -> bool,
    ) -> Result<()> {
        for item in self.active_forwards() {
            if !extra.contains(&item.target_port) && !self.ports().any(|p| p == item.target_port) {
                continue;
            }
            ensure!(
                !item.local_target()
                    && (literal_ip(&item.target_host).is_some()
                        || !maps_to_local(&item.target_host)),
                "转发目标不能是 JetClash 本机监听端口。 · A forward cannot target a local JetClash listener."
            );
        }
        Ok(())
    }

    pub(super) fn validate_forwards(&self) -> Result<()> {
        ensure!(
            self.forwards.len() <= 64,
            "最多可设置 64 条端口转发。 · Use up to 64 port forwards."
        );
        for item in &self.forwards {
            ensure!(
                item.local_port != 0 && item.target_port != 0,
                "端口范围：1–65535。 · Port must be 1–65535."
            );
            item.host()?;
            ensure!(
                item.proxy.len() <= 512
                    && item.proxy.trim() == item.proxy
                    && !item.proxy.contains(char::is_control),
                "转发代理名称无效。 · Invalid forwarding proxy name."
            );
        }
        self.check_forward_targets(&[])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn example() -> PortForward {
        PortForward {
            enabled: true,
            protocol: ForwardProtocol::Both,
            local_port: 31234,
            target_host: "api.example.invalid".into(),
            target_port: 8443,
            proxy: "Route".into(),
        }
    }

    #[test]
    fn disabled_entries_retain_their_details_without_reserving_a_port() -> Result<()> {
        let mut state = State::default();
        assert!(
            !serde_json::to_value(&state.network)?
                .as_object()
                .unwrap()
                .contains_key("forwards")
        );
        let mut entry = example();
        entry.local_port = state.network.mixed_port;
        entry.enabled = false;
        state.network.forwards.push(entry.clone());
        let saved = State::decode(&state.encode()?)?;
        assert_eq!(saved.network.forwards, [entry]);
        assert_eq!(saved.network.ports().count(), 1);
        state.network.forwards[0].enabled = true;
        assert!(state.validate().is_err());
        Ok(())
    }

    #[test]
    fn forwards_reject_malformed_addresses_and_cycles_without_echoing_input() -> Result<()> {
        let mut n = Network {
            forwards: vec![example()],
            ..Network::default()
        };
        n.validate()?;
        for invalid in [
            "",
            "https://private.invalid",
            "u:p@private.invalid",
            "private.invalid:8000",
            "bad%2fhost",
            "private.invalid\n",
            "bad..name",
            "127.1",
            "0.0.0.0",
            "::",
            "[::1]:80",
            "1.2.3.444",
            "*.invalid",
            "224.0.0.1",
            "v1.mux.cool",
            "Sp.MUX.sing-box.arpa.",
            "sp.packet-addr.v2fly.arpa",
            "sp.v2.udp-over-tcp.arpa",
            "sp.udp-over-tcp.arpa",
        ] {
            n.forwards[0].target_host = invalid.into();
            let err = n.validate().expect_err("accepted a malformed target");
            assert!(!err.to_string().contains("private.invalid"));
        }
        n.forwards[0] = example();
        n.forwards[0].proxy = "group/name".into();
        n.validate()?;
        n.forwards[0].proxy = "bad\nname".into();
        assert!(n.validate().is_err());
        n.forwards[0] = example();
        n.forwards[0].target_port = 0;
        assert!(n.validate().is_err());
        n.forwards[0].target_port = example().local_port;
        for host in ["127.0.0.1", "LOCALHOST.", "[::1]", "::ffff:127.0.0.1"] {
            n.forwards[0].target_host = host.into();
            assert!(n.validate().is_err(), "loop through {host}");
        }
        let mut second = example();
        second.local_port = 31235;
        second.target_port = example().local_port;
        second.target_host = "localhost".into();
        n.forwards[0].target_port = second.local_port;
        n.forwards.push(second);
        assert!(n.validate().is_err());
        Ok(())
    }
}
