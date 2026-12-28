use super::*;
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        self, CertificateError, ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    },
};

#[test]
fn udp_drain_requires_an_empty_queue_within_the_read_budget() {
    use io::ErrorKind;
    for (empty_at, success) in [(1, true), (4096, true), (4097, false)] {
        let mut reads = 0;
        let result = drain_queue(|| {
            reads += 1;
            if reads == empty_at {
                return Err(ErrorKind::WouldBlock.into());
            }
            match reads % 4 {
                0 => Err(ErrorKind::ConnectionReset.into()),
                1 => Err(ErrorKind::ConnectionRefused.into()),
                2 => Err(ErrorKind::Interrupted.into()),
                _ => Ok(()),
            }
        });
        assert_eq!(result.is_ok(), success, "empty at {empty_at}");
        assert_eq!(reads, empty_at.min(4096));
    }
    let mut reads = 0;
    let result = drain_queue(|| {
        reads += 1;
        Err(ErrorKind::InvalidInput.into())
    });
    assert!(result.is_err());
    assert_eq!(reads, 1);
}

#[tokio::test]
async fn udp_restage_keeps_the_socket_until_the_protocol_is_removed() -> Result<()> {
    use crate::data::ForwardProtocol;
    use std::net::UdpSocket as Datagram;

    let mut listeners = Listeners::default();
    let reserved = Datagram::bind((LOCAL, 0))?;
    let port = reserved.local_addr()?.port();
    let mut net = Network::default();
    net.forwards.push(PortForward {
        enabled: true,
        protocol: ForwardProtocol::Udp,
        local_port: port,
        target_host: "::1".into(),
        target_port: 12345,
        proxy: "DIRECT".into(),
    });
    // A real conflict must fail, even before there is a worker to stop.
    let conflict = listeners.stage(&net).unwrap_err();
    assert!(conflict.to_string().contains("Port already in use"));
    drop(reserved);
    listeners.stage(&net)?;
    let mut duplicate = net.clone();
    duplicate.forwards.push(net.forwards[0].clone());
    duplicate.forwards[1].protocol = ForwardProtocol::Both;
    assert!(listeners.stage(&duplicate).is_err());
    // Rebinding cannot succeed while this independent handle is open.
    let held = UdpSocket::from_std(listeners.clone_udp(port)?)?;
    let client = Datagram::bind((LOCAL, 0))?;
    client.send_to(b"queued", (LOCAL, port))?;
    timeout(CONNECT, held.peek_from(&mut [0; 16])).await??;
    net.forwards[0].proxy = "REJECT".into();
    net.forwards[0].protocol = ForwardProtocol::Both;
    listeners.stage(&net)?;
    listeners.drain_udp()?;
    assert_eq!(
        listeners
            .clone_udp(port)?
            .recv_from(&mut [0; 16])
            .unwrap_err()
            .kind(),
        io::ErrorKind::WouldBlock
    );
    drop(held);
    assert_eq!(
        Datagram::bind((LOCAL, port)).unwrap_err().kind(),
        io::ErrorKind::AddrInUse
    );
    net.forwards[0].protocol = ForwardProtocol::Tcp;
    listeners.stage(&net)?;
    assert_eq!(
        Datagram::bind((LOCAL, port)).unwrap_err().kind(),
        io::ErrorKind::AddrInUse
    );
    listeners.commit();
    assert!(listeners.clone_udp(port).is_err());
    Datagram::bind((LOCAL, port))?;
    Ok(())
}

#[test]
fn udp_bridge_only_retries_specific_port_conflicts() {
    use io::ErrorKind;
    assert!(source_port_conflict(&ErrorKind::AddrInUse.into()));
    assert_eq!(
        source_port_conflict(&io::Error::from_raw_os_error(10013)),
        cfg!(windows)
    );
    for kind in [
        ErrorKind::AddrNotAvailable,
        ErrorKind::InvalidInput,
        ErrorKind::PermissionDenied,
        ErrorKind::OutOfMemory,
    ] {
        assert!(!source_port_conflict(&kind.into()), "{kind:?}");
    }
}

#[tokio::test]
async fn udp_bridge_releases_both_sides_of_rejected_source_ports() -> Result<()> {
    let mut ports = crate::fixture_ports::FixturePorts::default();
    let (tcp, held_udp, udp_busy) = ports.pair(LOCAL)?;
    let (held_tcp, udp, tcp_busy) = ports.pair(LOCAL)?;
    let (free_tcp, free_udp, free) = ports.pair(LOCAL)?;
    drop((tcp, udp, free_tcp, free_udp));

    let socket = udp_source([udp_busy, tcp_busy, free])?;
    assert_eq!(socket.local_addr()?, (LOCAL, free).into());
    let _probe = std::net::UdpSocket::bind(socket.local_addr()?)?;
    let _released_tcp = std::net::TcpListener::bind((LOCAL, udp_busy))?;
    let _released_udp = std::net::UdpSocket::bind((LOCAL, tcp_busy))?;
    assert_eq!(held_udp.local_addr()?.port(), udp_busy);
    assert_eq!(held_tcp.local_addr()?.port(), tcp_busy);
    Ok(())
}

#[tokio::test]
async fn udp_bridge_skips_an_occupied_datagram_port_without_claiming_it() -> Result<()> {
    let listener = TcpListener::bind((LOCAL, 0)).await?;
    let mut ports = crate::fixture_ports::FixturePorts::default();
    let (tcp, udp, port) = ports.pair(LOCAL)?;
    drop(tcp);
    let occupied = std::net::UdpSocket::bind((LOCAL, port)).unwrap_err();
    assert!(
        occupied.kind() == io::ErrorKind::AddrInUse
            || (cfg!(windows) && occupied.raw_os_error() == Some(10013)),
        "{occupied:?}"
    );
    let socket = udp_source(std::iter::once(port).chain([0; 16]))?;
    let source = socket.local_addr()?;
    assert_eq!(source.ip(), LOCAL);
    assert_ne!(source.port(), port);
    assert_ne!(source.port(), 0);
    let _available = std::net::UdpSocket::bind(source)?;
    let connection = socket.connect(listener.local_addr()?).await?;
    assert_eq!(connection.local_addr()?, source);
    assert_eq!(listener.accept().await?.1, source);
    let mut candidates = [port; 4].into_iter();
    let error = udp_source(&mut candidates).unwrap_err();
    assert_eq!(candidates.len(), 0);
    assert_eq!(error.raw_os_error(), occupied.raw_os_error());
    // Discarded candidates must release their TCP binds without disturbing UDP.
    let _tcp = TcpListener::bind((LOCAL, port)).await?;
    assert_eq!(udp.local_addr()?.port(), port);
    Ok(())
}

#[test]
fn retirement_retries_failed_final_scans_and_acknowledges_only_covered_batches() {
    let now = Instant::now();
    let end = now + Retired::WINDOW;
    let step = Duration::from_secs(1);
    let mut retired = Retired::default();
    let first = BTreeMap::from([("first".into(), 1001)]);
    let second = BTreeMap::from([("second".into(), 1001)]);
    retired.record(first.clone(), now);
    assert!(retired.due(now).is_none());
    assert_eq!(retired.due(now + step), Some(first.clone()));
    retired.confirmed_empty(now + step);
    // No worker was available when the original deadline elapsed.
    assert_eq!(retired.due(end + step), Some(first.clone()));
    assert!(retired.due(end + step).is_none());
    assert_eq!(retired.due(end + step * 2), Some(first));
    retired.record(second.clone(), end + step * 2);
    retired.confirmed_empty(end + step * 2);
    assert_eq!(retired.due(end + step * 3), Some(second.clone()));
    let end = end + step * 2 + Retired::WINDOW;
    for attempt in 0..Retired::FINAL_ATTEMPTS {
        assert_eq!(
            retired.due(end + step * u32::from(attempt)),
            Some(second.clone())
        );
    }
    assert!(retired.due(end + step * 100).is_none());
    assert!(retired.batches.is_empty());
}

#[test]
fn retirement_window_is_bounded_and_dies_with_the_process() {
    let now = Instant::now();
    let mut retired = Retired::default();
    let token = Arc::downgrade(&retired.lifetime);
    for i in 0..=Retired::MAX_BATCHES {
        retired.record(BTreeMap::from([(i.to_string(), 1001)]), now);
    }
    let end = now + Retired::WINDOW;
    let pending = retired.due(end).unwrap();
    assert_eq!(pending.len(), Retired::MAX_BATCHES);
    assert!(!pending.contains_key("0"));
    retired.confirmed_empty(end);
    assert!(retired.due(end + Retired::WINDOW).is_none());
    drop(retired);
    assert!(token.upgrade().is_none());
}

fn acceptor(identity: &Gateway) -> Result<TlsAcceptor> {
    let pem = |field: &str| identity.config[field].as_str().unwrap().as_bytes();
    let server = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from_pem_slice(pem("certificate"))?],
            PrivateKeyDer::from_pem_slice(pem("private-key"))?,
        )?;
    Ok(TlsAcceptor::from(Arc::new(server)))
}

#[tokio::test]
async fn verification_and_route_reject_a_replaced_loopback_identity() -> Result<()> {
    let listener = TcpListener::bind((LOCAL, 0)).await?;
    let port = listener.local_addr()?.port();
    let gateway = Arc::new(Gateway::new(port, "")?);
    let gateways = Gateways {
        policies: BTreeMap::from([(String::new(), gateway.clone())]),
        ..Default::default()
    };
    let trusted = acceptor(&gateway)?;
    let replacement = acceptor(&Gateway::new(port, "")?)?;
    let route = Route {
        gateway,
        request: b"synthetic request".to_vec(),
        udp: false,
    };
    let serve = async |tls: TlsAcceptor| {
        let (socket, _) = listener.accept().await?;
        tls.accept(socket).await
    };
    timeout(CONNECT * 2, async {
        let (verified, accepted) = tokio::join!(gateways.verify(), serve(trusted));
        verified?;
        drop(accepted?);

        for probe in [true, false] {
            let client = async {
                if probe {
                    gateways.verify().await
                } else {
                    route.open().await.map(drop)
                }
            };
            let (result, accepted) = tokio::join!(client, serve(replacement.clone()));
            let err = result.unwrap_err();
            let cause = err.downcast_ref::<io::Error>().and_then(io::Error::get_ref);
            assert!(
                matches!(
                    cause.and_then(|e| e.downcast_ref::<rustls::Error>()),
                    Some(rustls::Error::InvalidCertificate(
                        CertificateError::BadSignature | CertificateError::UnknownIssuer
                    ))
                ),
                "{err:?}"
            );
            assert!(accepted.is_err(), "replacement completed TLS");
        }
        Ok::<_, anyhow::Error>(())
    })
    .await?
}

struct Admission {
    core: TcpListener,
    slots: Arc<Semaphore>,
    budget: Arc<Semaphore>,
    drops: Arc<UdpCounters>,
    listeners: JoinSet<Result<()>>,
}

impl Admission {
    async fn new(slots: usize, bytes: usize) -> Result<Self> {
        Ok(Self {
            core: TcpListener::bind((LOCAL, 0)).await?,
            slots: Arc::new(Semaphore::new(slots)),
            budget: Arc::new(Semaphore::new(bytes)),
            drops: Arc::default(),
            listeners: JoinSet::new(),
        })
    }

    async fn client(&mut self) -> Result<UdpSocket> {
        let route = Arc::new(Route {
            gateway: Arc::new(Gateway::new(self.core.local_addr()?.port(), "")?),
            request: vec![0],
            udp: true,
        });
        let socket = Arc::new(UdpSocket::bind((LOCAL, 0)).await?);
        let client = UdpSocket::bind((LOCAL, 0)).await?;
        client.connect(socket.local_addr()?).await?;
        self.listeners.spawn(Socket::Udp(socket, route).serve(
            self.slots.clone(),
            self.budget.clone(),
            self.drops.clone(),
        ));
        Ok(client)
    }

    async fn expect(&self, slots: usize, bytes: usize, saturated: u64) {
        let state = || {
            (
                self.slots.available_permits(),
                self.budget.available_permits(),
                self.drops.saturated.load(Ordering::Relaxed),
            )
        };
        let expected = (slots, bytes, saturated);
        let _ = timeout(CONNECT / 2, async {
            while state() != expected {
                tokio::task::yield_now().await;
            }
        })
        .await;
        assert_eq!(
            state(),
            expected,
            "(free slots, free bytes, saturation drops)"
        );
        assert_eq!(self.drops.oversized.load(Ordering::Relaxed), 0);
    }
}

#[tokio::test]
async fn full_udp_queue_drops_only_the_excess_packet() -> Result<()> {
    let mut server = Admission::new(2, UDP_QUEUE + 1).await?;
    let client = server.client().await?;
    // Leave TLS pending so no packet can be dequeued during admission.
    for remaining in (1..=UDP_QUEUE).rev() {
        client.send(&[1]).await?;
        server.expect(1, remaining, 0).await;
    }
    let (pending, _) = timeout(CONNECT, server.core.accept()).await??;
    client.send(&[2]).await?;
    server.expect(1, 1, 1).await;
    let other = UdpSocket::bind((LOCAL, 0)).await?;
    other.send_to(&[4], client.peer_addr()?).await?;
    let (independent, _) = timeout(CONNECT, server.core.accept()).await??;
    server.expect(0, 0, 1).await;
    drop(independent);
    server.expect(1, 1, 1).await;
    drop(pending);
    server.expect(2, UDP_QUEUE + 1, 1).await;
    client.send(&[3]).await?;
    server.expect(1, UDP_QUEUE, 1).await;
    Ok(())
}

async fn shared_limit(slots: usize, bytes: usize) -> Result<()> {
    let mut server = Admission::new(slots, bytes).await?;
    let first = server.client().await?;
    let second = server.client().await?;
    first.send(&[1, 2]).await?;
    let (pending, _) = timeout(CONNECT, server.core.accept()).await??;
    server.expect(slots - 1, bytes - 2, 0).await;
    second.send(&[3, 4]).await?;
    server.expect(slots - 1, bytes - 2, 1).await;
    drop(pending);
    server.expect(slots, bytes, 1).await;
    second.send(&[5, 6]).await?;
    let (retry, _) = timeout(CONNECT, server.core.accept()).await??;
    server.expect(slots - 1, bytes - 2, 1).await;
    drop(retry);
    server.expect(slots, bytes, 1).await;
    Ok(())
}

#[tokio::test]
async fn shared_byte_budget_recovers_across_udp_ports() -> Result<()> {
    shared_limit(2, 2).await
}

#[tokio::test]
async fn shared_flow_slot_recovers_across_udp_ports() -> Result<()> {
    shared_limit(1, 4).await
}
