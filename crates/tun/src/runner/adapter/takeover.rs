//! Only the separately approved workflow on a disposable guest may run
//! these cases. All non-fixture traffic is rejected for the short lease.
use super::*;
use std::{io::ErrorKind, sync::mpsc, thread};

#[derive(Clone, Copy)]
pub(crate) struct Case {
    strict: bool,
}

pub(crate) fn selected() -> &'static [Case] {
    if option_env!("JETCLASH_TEST_SCOPE") == Some("takeover") {
        &[Case { strict: false }, Case { strict: true }]
    } else {
        &[]
    }
}

// Ask the kernel to select a source for documentation addresses outside
// the Fake IP pools. UDP connect does not send a packet. A guest may have
// no native IPv6 route before activation. Keep addresses in memory only.
const DESTINATIONS: [&str; 5] = [
    "192.0.2.11",
    "198.51.100.12",
    "203.0.113.13",
    "2001:db8::14",
    "3fff::15",
];

fn sources() -> Result<Vec<Option<IpAddr>>> {
    DESTINATIONS
        .iter()
        .map(|s| {
            let ip: IpAddr = s.parse()?;
            let udp = UdpSocket::bind(if ip.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" })?;
            match udp.connect(SocketAddr::new(ip, 443)) {
                Ok(()) => {
                    let src = udp.local_addr()?.ip();
                    ensure!(
                        !src.is_unspecified()
                            && !src.is_loopback()
                            && src.is_ipv6() == ip.is_ipv6()
                    );
                    Ok(Some(src))
                }
                Err(e)
                    if ip.is_ipv6()
                        && matches!(
                            e.kind(),
                            ErrorKind::NetworkUnreachable
                                | ErrorKind::HostUnreachable
                                | ErrorKind::AddrNotAvailable
                        ) =>
                {
                    Ok(None)
                }
                Err(e) => Err(e.into()),
            }
        })
        .collect()
}

fn check_sources(actual: &[Option<IpAddr>], active: bool) -> Result<()> {
    ensure!(actual.len() == DESTINATIONS.len());
    for (dest, observed) in DESTINATIONS.iter().zip(actual) {
        let v6 = dest.parse::<IpAddr>()?.is_ipv6();
        let expected = if v6 { V6 } else { V4 }.parse::<IpNet>()?.addr();
        ensure!(
            (observed.is_some() || v6) && (*observed == Some(expected)) == active,
            "Unexpected default route selection, IPv6={v6}, active={active}"
        );
    }
    Ok(())
}

impl Case {
    fn settings(self) -> Result<Adapter> {
        let adapter = Adapter::settings(
            json!({
                "auto-route":true, "strict-route":self.strict,
                "auto-detect-interface":true, "dns-hijack":["any:53"]
            }),
            "mixed",
        )?;
        ensure!(
            adapter.route_exclude_address.is_empty()
                && adapter.registers_dns()
                && adapter.dns_mode.is_empty()
                && adapter.render(true)["dns-mode"] == "hijack"
        );
        Ok(adapter)
    }

    pub(crate) fn run(self) -> Result<()> {
        guard(if cfg!(windows) { "Windows" } else { "macOS" })?;
        ensure!(!selected().is_empty() && generation()? == Generation::Single && !enabled());
        let before = sources().context("VM uplink route selection")?;
        check_sources(&before, false)?;
        exercise(self.settings()?, true, |session, doc| {
            let policy = Policy::check(doc)?;
            ensure!(
                policy.ipv6
                    && policy.adapter.auto_route
                    && policy.adapter.strict_route == self.strict
                    && policy.adapter.route_exclude_address.is_empty()
                    && !policy.lan
                    && doc["rules"] == json!(["MATCH,REJECT"])
                    && doc.get("proxies").is_none()
                    && doc["dns"]["nameserver"] == json!(["127.0.0.1:1"])
            );
            // Bound the period when the guest's own runner can lose its
            // uplink. If this test deadlocks, exiting only this client closes
            // the lease and the independent service tears down the session.
            thread::scope(|scope| {
                let (disarm, alarm) = mpsc::channel::<()>();
                scope.spawn(move || {
                    if matches!(
                        alarm.recv_timeout(Duration::from_secs(25)),
                        Err(mpsc::RecvTimeoutError::Timeout)
                    ) {
                        std::process::exit(124);
                    }
                });
                let result = (|| -> Result<()> {
                    session.commit().context("Activate default routes")?;
                    check(session, doc, true)?;
                    check_sources(&sources()?, true)?;
                    system_resolver(true).context("Default system resolver")?;
                    traffic::default_routes(session, doc)
                        .context("Traffic under default routes")?;
                    check_sources(&sources()?, true)?;
                    check(session, doc, true)
                })();
                let stopped = session.stop();
                drop(disarm);
                stopped.context("Confirm teardown after default routes")?;
                result
            })
        })?;
        let after = sources()?;
        check_sources(&after, false)?;
        ensure!(after == before, "VM uplink selection changed after stop");
        Ok(())
    }

    pub(crate) fn report(self) {
        let mode = if self.strict { "strict mixed" } else { "mixed" };
        println!(
            "PASS: default routes: {mode} dual-stack, system DNS, TCP/UDP via loopback and recovery"
        );
    }
}

#[test]
fn both_default_route_families_must_move_together() -> Result<()> {
    let mut original: Vec<Option<IpAddr>> = vec![Some("10.0.0.1".parse()?); 3];
    original.extend([None, None]);
    let mut active = vec![Some(V4.parse::<IpNet>()?.addr()); 3];
    active.extend([Some(V6.parse::<IpNet>()?.addr()); 2]);
    check_sources(&original, false)?;
    check_sources(&active, true)?;
    ensure!(check_sources(&[], true).is_err());
    for i in 0..DESTINATIONS.len() {
        let mut partial = active.clone();
        partial[i] = original[i];
        ensure!(check_sources(&partial, true).is_err() && check_sources(&partial, false).is_err());
    }
    for strict in [false, true] {
        let adapter = Case { strict }.settings()?;
        ensure!(adapter.strict_route == strict && adapter.auto_route && adapter.stack == "mixed");
    }
    Ok(())
}
