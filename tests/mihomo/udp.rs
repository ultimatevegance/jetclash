use super::*;
use jetclash::data::{ForwardProtocol, PortForward};

#[test]
#[ignore = "requires the verified native Mihomo executable"]
fn forwarding_udp_initial_burst_keeps_one_peer() -> Result<()> {
    let root = tempfile::tempdir()?;
    let mut s = state()?;
    let mut core = Mihomo::new(root.path());
    let (local, reserved, port) = socket_pair()?;
    let client = UdpSocket::bind((HOST, 0))?;
    let target = UdpSocket::bind((HOST, 0))?;
    target.set_read_timeout(Some(Duration::from_secs(3)))?;
    s.network.forwards.push(PortForward {
        enabled: true,
        protocol: ForwardProtocol::Udp,
        local_port: port,
        target_host: HOST.to_string(),
        target_port: target.local_addr()?.port(),
        proxy: "DIRECT".into(),
    });
    drop((local, reserved));
    core.start(&s)?;
    let mut seen = [false; 32];
    for seq in 0..seen.len() {
        client.send_to(&[seq as u8], (HOST, port))?;
    }
    let mut peer = None;
    for _ in 0..seen.len() {
        let mut packet = [0; 2];
        let (len, from) = target.recv_from(&mut packet)?;
        assert_eq!(len, 1);
        assert_eq!(*peer.get_or_insert(from), from);
        seen[usize::from(packet[0])] = true;
    }
    assert!(seen.into_iter().all(|received| received));
    core.stop()?;
    Ok(())
}
