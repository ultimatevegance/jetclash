//! Exercise each stream transport admitted on macOS against a separate,
//! local Mihomo peer. Only the peer may reach the ephemeral IPv6 echo port.
use super::*;
use anyhow::Context;
use jetclash::data::{ForwardProtocol, PortForward};
use serde_json::{Value, json};
use uuid::Uuid;

fn endpoints(kind: &str, port: u16) -> Result<(Value, Value)> {
    let id = Uuid::new_v4().to_string();
    let inbound = if kind == "ss" { "shadowsocks" } else { kind };
    let mut listener = json!({"name":"loop","listen":HOST,"port":port,"type":inbound});
    let mut node = json!({"name":"Test","type":kind,"server":HOST,"port":port,"udp":true});
    if kind == "ss" {
        for config in [&mut listener, &mut node] {
            config["password"] = json!(id);
            config["cipher"] = json!("aes-128-gcm");
        }
        // A native datagram to the relay has nowhere to go.
        listener["udp"] = json!(false);
        node["udp-over-tcp"] = json!(true);
    } else {
        let identity = rcgen::generate_simple_self_signed(vec![HOST.to_string()])?;
        listener["certificate"] = json!(identity.cert.pem());
        listener["private-key"] = json!(identity.signing_key.serialize_pem());
        node["tls"] = json!(true);
        node["network"] = json!("tcp");
        node["fingerprint"] = json!(jetclash_updates::digest(identity.cert.der().as_ref()));
        if kind == "trojan" {
            listener["users"] = json!([{"username":"test","password":id}]);
            node["password"] = json!(id);
        } else {
            listener["users"] = json!([{"username":"test","uuid":id}]);
            node["uuid"] = json!(id);
            if kind == "vmess" {
                node["alterId"] = json!(0);
                node["cipher"] = json!("auto");
            }
        }
    }
    Ok((listener, node))
}

fn exchange(kind: &str) -> Result<()> {
    let peer_root = tempfile::tempdir()?;
    let root = tempfile::tempdir()?;
    let mut relay = Mihomo::new(peer_root.path());
    let mut core = Mihomo::new(root.path());
    let mut ports = FixturePorts::default();
    let mut peer = ports.state()?;
    let mut s = ports.state()?;
    let (reserved, datagrams, port) = ports.pair(HOST)?;
    let (listener, node) = endpoints(kind, port)?;
    let target = ports.udp(UDP_TARGET)?;
    let dest = target.local_addr()?.port();
    target.set_read_timeout(Some(Duration::from_secs(4)))?;
    peer.network.builtins = false;
    peer.profiles[0].yaml = format!(
        "rules: ['AND,((IP-CIDR6,::1/128,no-resolve),(DST-PORT,{dest})),DIRECT','MATCH,REJECT']"
    )
    .into();
    peer.network.extra_yaml = json!({"listeners":[listener]}).to_string();
    drop(reserved);
    relay
        .start(&peer)
        .map_err(|_| anyhow::anyhow!("relay startup failed"))?;

    let (_guard, local, _) = ports.pair(HOST)?;
    let addr = local.local_addr()?;
    let client = ports.udp(HOST)?;
    client.set_read_timeout(Some(Duration::from_secs(4)))?;
    s.network.builtins = false;
    s.profiles[0].yaml = json!({"proxies":[node],"rules":["MATCH,REJECT"]})
        .to_string()
        .into();
    s.network.forwards.push(PortForward {
        enabled: true,
        protocol: ForwardProtocol::Udp,
        local_port: addr.port(),
        target_host: UDP_TARGET.to_string(),
        target_port: dest,
        proxy: "Test".into(),
    });
    drop(local);
    core.start(&s)
        .map_err(|_| anyhow::anyhow!("client startup failed"))?;
    let mut first = None;
    let mut packet = [0u8; 32];
    for i in 0..4 {
        let request = [i, 0, 1, 255, 0];
        client.send_to(&request, addr)?;
        let (n, from) = target.recv_from(&mut packet).context("request")?;
        assert_eq!(from.ip(), UDP_TARGET);
        assert_eq!(&packet[..n], request);
        assert_eq!(*first.get_or_insert(from), from);
        let response = [255, 254, 0, i];
        target.send_to(&response, from)?;
        let (n, from) = client.recv_from(&mut packet).context("reply")?;
        assert_eq!(from, addr);
        assert_eq!(&packet[..n], response);
    }
    for (api, route) in [(core.api()?, "Test"), (relay.api()?, "DIRECT")] {
        let items = api.connections()?.items;
        assert_eq!(items.len(), 1, "{kind}: number of trackers for {route}");
        let record = &items[0];
        assert_eq!(record.network, "udp");
        assert_eq!(record.destination_port, Some(dest));
        assert!(record.chains.iter().any(|item| item == route));
        assert!(record.download >= 16 && record.upload >= 20);
    }
    core.stop()?;
    relay.stop()?;
    UdpSocket::bind(addr)?;
    TcpListener::bind((HOST, port))?;
    datagrams.set_nonblocking(true)?;
    assert_eq!(
        datagrams.recv(&mut packet).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock,
        "{kind} sent a datagram to the TCP relay"
    );
    Ok(())
}

#[test]
#[ignore = "requires the verified native Mihomo executable"]
fn supported_proxies_carry_datagrams_on_streams() -> Result<()> {
    for kind in ["vless", "trojan", "vmess", "ss"] {
        exchange(kind).context(kind)?;
    }
    Ok(())
}
