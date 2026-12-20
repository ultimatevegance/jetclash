//! Exercise application traffic through the native adapter. A local SOCKS
//! fixture accepts only a loopback destination we hold open. It never dials
//! that destination or forwards a packet. No system resolver is needed.
use super::*;
use std::{io::ErrorKind, thread, time::Instant};

const NAME: &str = "echo.jetclash.test";

fn accept(listener: &TcpListener) -> Result<TcpStream> {
    listener.set_nonblocking(true)?;
    let end = Instant::now() + WAIT;
    let (mut stream, addr) = loop {
        match listener.accept() {
            Ok(pair) => break pair,
            Err(e) if e.kind() == ErrorKind::WouldBlock && Instant::now() < end => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) => return Err(e).context("Missing loopback proxy request"),
        }
    };
    ensure!(addr.ip().is_loopback());
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(WAIT))?;
    stream.set_write_timeout(Some(WAIT))?;
    let mut greeting = [0; 3];
    stream.read_exact(&mut greeting)?;
    ensure!(greeting == [5, 1, 0]);
    stream.write_all(&[5, 0])?;
    Ok(stream)
}

fn address(prefix: [u8; 3], port: u16) -> [u8; 10] {
    let [a, b, c] = prefix;
    let [hi, lo] = port.to_be_bytes();
    [a, b, c, 1, 127, 0, 0, 1, hi, lo]
}

fn respond(
    proxy: &TcpListener,
    udp: Option<&UdpSocket>,
    target: u16,
    nonce: [u8; 16],
) -> Result<TcpStream> {
    let mut control = accept(proxy)?;
    let mut request = [0; 10];
    control.read_exact(&mut request)?;
    let mut reply = nonce;
    reply.reverse();
    if let Some(socket) = udp {
        ensure!(request == [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
        control.write_all(&address([5, 0, 0], socket.local_addr()?.port()))?;
        socket.set_read_timeout(Some(WAIT))?;
        let mut packet = [0; 64];
        let (n, peer) = socket
            .recv_from(&mut packet)
            .context("Missing SOCKS datagram")?;
        ensure!(peer.ip().is_loopback() && n == nonce.len() + 10);
        ensure!(packet[..10] == address([0; 3], target) && packet[10..n] == nonce);
        packet[10..n].copy_from_slice(&reply);
        ensure!(socket.send_to(&packet[..n], peer)? == n);
    } else {
        ensure!(request == address([5, 1, 0], target));
        control.write_all(&address([5, 0, 0], proxy.local_addr()?.port()))?;
        let mut data = [0; 16];
        control.read_exact(&mut data)?;
        ensure!(data == nonce);
        control.write_all(&reply)?;
    }
    // Retain the connection until the caller has checked its live tracker.
    Ok(control)
}

fn tracker(rows: &Value, src: SocketAddr, port: u16, network: &str) -> Result<bool> {
    // The pinned controller serializes both port numbers as JSON strings.
    let source = src.port().to_string();
    let target = port.to_string();
    let mut matching = rows["connections"]
        .as_array()
        .context("Missing connections")?
        .iter()
        .filter(|row| {
            let meta = &row["metadata"];
            meta["network"] == network
                && meta["sourcePort"] == source
                && meta["destinationPort"] == target
        });
    let row = matching.next().context("Missing synthetic connection")?;
    let meta = &row["metadata"];
    ensure!(
        matching.next().is_none()
            && meta["type"] == "Tun"
            && meta["sourceIP"] == src.ip().to_string(),
        "Unexpected TUN source"
    );
    ensure!(
        meta["host"] == NAME
            && row["rule"] == "Domain"
            && row["rulePayload"] == NAME
            && row["chains"] == json!(["Echo", "Test"]),
        "Unexpected domain rule or outbound chain"
    );
    ensure!(
        row["upload"].as_u64().is_some_and(|n| n >= 16)
            && row["download"].as_u64().is_some_and(|n| n >= 16),
        "Missing application bytes"
    );
    let path = meta["processPath"]
        .as_str()
        .context("Missing process field")?;
    let name = meta["process"].as_str().context("Missing process field")?;
    if path.is_empty() && name.is_empty() {
        return Ok(false);
    }
    let exe = std::env::current_exe()?;
    ensure!(
        exe.file_name().is_some_and(|n| n == name) && exe.to_str().is_some_and(|p| p == path),
        "Mismatched socket owner"
    );
    Ok(true)
}

fn exchange(
    session: &Session,
    proxy: &TcpListener,
    relay: &UdpSocket,
    port: u16,
    ipv6: bool,
) -> Result<[bool; 2]> {
    let fake = probe(ipv6, "echo", ipv6)?;
    let dest = SocketAddr::new(fake, port);
    let expected = if ipv6 { V6 } else { V4 }.parse::<IpNet>()?.addr();
    let udp = UdpSocket::bind(if ipv6 { "[::]:0" } else { "0.0.0.0:0" })?;
    udp.connect(dest)?;
    ensure!(
        udp.local_addr()?.ip() == expected,
        "Unexpected Fake IP route"
    );
    udp.set_read_timeout(Some(WAIT))?;
    let nonce = *uuid::Uuid::new_v4().as_bytes();
    let mut reply = nonce;
    reply.reverse();
    let (mut tcp, _upstream) = thread::scope(|scope| -> Result<_> {
        let receiver = scope.spawn(|| respond(proxy, None, port, nonce));
        let mut client = TcpStream::connect_timeout(&dest, WAIT)?;
        ensure!(client.local_addr()?.ip() == expected);
        client.set_read_timeout(Some(WAIT))?;
        client.set_write_timeout(Some(WAIT))?;
        client.write_all(&nonce)?;
        Ok((client, receiver.join().expect("SOCKS fixture")?))
    })
    .context("TCP through loopback SOCKS")?;
    let mut data = [0; 16];
    tcp.read_exact(&mut data)?;
    ensure!(data == reply);
    ensure!(udp.send(&nonce)? == nonce.len());
    let _association =
        respond(proxy, Some(relay), port, nonce).context("UDP through loopback SOCKS")?;
    let mut packet = [0; 64];
    let n = udp.recv(&mut packet)?;
    ensure!(packet[..n] == reply);
    let rows = read(session, "/connections")?;
    let tcp_owner = tracker(&rows, tcp.local_addr()?, port, "tcp").context("TCP tracker")?;
    let udp_owner = tracker(&rows, udp.local_addr()?, port, "udp").context("UDP tracker")?;
    Ok([tcp_owner, udp_owner])
}

pub(super) fn run(session: &Session, doc: &Value, ipv6: bool) -> Result<Vec<[bool; 2]>> {
    ensure!(matches!(selected(), Some(("adapter", _))));
    let (proxy, relay) = port_pair()?;
    let (tcp, udp) = port_pair()?;
    let target = tcp.local_addr()?.port();
    let mut test = doc.clone();
    test["find-process-mode"] = "always".into();
    test["dns"]["use-hosts"] = false.into();
    test["hosts"] = json!({(NAME):"127.0.0.1"});
    test["proxies"] = json!([{"name":"Echo","type":"socks5","server":"127.0.0.1",
                             "port":proxy.local_addr()?.port(),"udp":true}]);
    test["proxy-groups"] = json!([{"name":"Test","type":"select","proxies":["Echo"]}]);
    test["rules"] = json!([format!("DOMAIN,{NAME},Test"), "MATCH,REJECT"]);
    ensure!(Policy::check(&test)? == Policy::check(doc)?);
    session.access().reload(test)?;
    let mut owners = vec![exchange(session, &proxy, &relay, target, false).context("IPv4")?];
    if ipv6 {
        owners.push(exchange(session, &proxy, &relay, target, true).context("IPv6")?);
    }
    // Any attempt to use the mapped address directly is a failure.
    tcp.set_nonblocking(true)?;
    udp.set_nonblocking(true)?;
    ensure!(matches!(tcp.accept(), Err(e) if e.kind() == ErrorKind::WouldBlock));
    ensure!(matches!(udp.recv_from(&mut [0; 1]), Err(e) if e.kind() == ErrorKind::WouldBlock));
    session.access().reload(doc.clone())?;
    check(session, doc, true)?;
    Ok(owners)
}

#[test]
fn require_a_unique_live_tun_flow_and_both_directions() -> Result<()> {
    let addr = "198.18.0.1:10456".parse()?;
    let row = json!({
        "metadata":{"type":"Tun", "network":"tcp", "host":NAME, "sourceIP":"198.18.0.1",
                    "sourcePort":"10456", "destinationPort":"5678", "process":"", "processPath":""},
        "chains":["Echo","Test"],"rule":"Domain","rulePayload":NAME,"upload":16,"download":16
    });
    let observed = |rows: &[&Value]| tracker(&json!({"connections":rows}), addr, 5678, "tcp");
    ensure!(!observed(&[&row])?);
    ensure!(observed(&[]).is_err() && observed(&[&row, &row]).is_err());
    for (key, bad) in [
        ("type", "Socks5"),
        ("host", "other.test"),
        ("sourcePort", "1234"),
        ("destinationPort", "5679"),
        ("process", "other"),
        ("network", "udp"),
    ] {
        let mut other = row.clone();
        other["metadata"][key] = bad.into();
        ensure!(observed(&[&other]).is_err());
    }
    for (key, bad) in [
        ("chains", json!(["Test", "Echo"])),
        ("rule", json!("Match")),
        ("rulePayload", json!("other.test")),
        ("upload", json!(15)),
        ("download", json!(0)),
    ] {
        let mut other = row.clone();
        other[key] = bad;
        ensure!(observed(&[&other]).is_err());
    }
    Ok(())
}
