//! Explicitly opted-in, isolated device checks. The only auto-routes are
//! the two reserved test pools. No default route, DNS registration, remote
//! resolver, user node, profile or direct outbound is part of this fixture.
use super::*;
use crate::hosted::{DNS4, DNS6, V4, V6};
use ipnet::IpNet;
use std::{
    io::{Read, Write},
    net::{IpAddr, SocketAddr, TcpStream},
};

const V4_POOL: &str = "198.18.0.0/16";
const V6_POOL: &str = "fdfe:dcba:9876::/64";
const WAIT: Duration = Duration::from_secs(3);

// Remove the opposite half at each bit on the path to the desired CIDR.
// Confirm coverage independently before sending the exclusion list.
fn exclusions(pool: IpNet) -> Result<Vec<String>> {
    let mut subnet = IpNet::new(pool.addr(), 0)?.trunc();
    let mut out = Vec::new();
    for bits in 1..=pool.prefix_len() {
        let mut halves = subnet.subnets(bits)?;
        let a = halves.next().context("Missing lower half")?;
        let b = halves.next().context("Missing upper half")?;
        let (keep, exclude) = if a.contains(&pool) { (a, b) } else { (b, a) };
        ensure!(keep.contains(&pool) && !exclude.contains(&pool));
        out.push(exclude);
        subnet = keep;
    }
    ensure!(subnet == pool && !out.is_empty());
    let mut all = out.clone();
    all.push(pool);
    ensure!(IpNet::aggregate(&all) == [IpNet::new(pool.addr(), 0)?.trunc()]);
    Ok(out.into_iter().map(|n| n.to_string()).collect())
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Case {
    stack: &'static str,
    auto: bool,
    ipv6: bool,
    strict: bool,
}

pub(crate) const CASES: &[Case] = &[
    Case {
        stack: "mixed",
        auto: false,
        ipv6: false,
        strict: false,
    },
    Case {
        stack: "mixed",
        auto: true,
        ipv6: false,
        strict: false,
    },
    Case {
        stack: "gvisor",
        auto: true,
        ipv6: true,
        strict: false,
    },
    Case {
        stack: "system",
        auto: true,
        ipv6: true,
        strict: true,
    },
    Case {
        stack: "mips",
        auto: true,
        ipv6: true,
        strict: false,
    },
];

impl Case {
    pub(super) fn settings(self) -> Result<Adapter> {
        let mut cuts = Vec::new();
        if self.auto {
            cuts = exclusions(V4_POOL.parse()?)?;
            if self.ipv6 {
                cuts.extend(exclusions(V6_POOL.parse()?)?);
            }
        }
        let adapter = Adapter::settings(
            json!({"auto-route":self.auto, "strict-route":self.strict, "dns-mode":"disabled",
                "route-exclude-address":cuts, "dns-hijack":["any:53"]}),
            self.stack,
        )?;
        ensure!(
            !adapter.registers_dns() && (!self.auto || !adapter.route_exclude_address.is_empty())
        );
        Ok(adapter)
    }

    pub(crate) fn run(self) -> Result<()> {
        super::guard(if cfg!(windows) { "Windows" } else { "macOS" })?;
        ensure!(enabled());
        exercise(self.settings()?, self.ipv6, |session, doc| {
            session.commit().context("Native activation")?;
            check(session, doc, true)?;
            if self.auto {
                exchange(false).context("TUN IPv4")?;
                if self.ipv6 {
                    exchange(true).context("TUN IPv6")?;
                }
            }
            // Exercise a full lease renewal after activation.
            std::thread::sleep(Duration::from_millis(1300));
            check(session, doc, true).context("Active controller after heartbeat")
        })
        .with_context(|| format!("{self:?}"))
    }
}

pub(crate) fn enabled() -> bool {
    option_env!("JETCLASH_TEST_SCOPE") == Some("adapter")
        && std::env::var("JETCLASH_TEST_SCOPE").as_deref() == Ok("adapter")
}

pub(super) fn exchange(ipv6: bool) -> Result<()> {
    // A single A query for ci.jetclash.test. Expect the same fake IPv4 on
    // each transport, including DNS over an IPv6 tunnel.
    let query = b"\x72\x26\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x02ci\x08jetclash\x04test\x00\x00\x01\x00\x01";
    let dest = SocketAddr::new(if ipv6 { DNS6 } else { DNS4 }.parse()?, 53);
    let source = if ipv6 { V6 } else { V4 }.parse::<IpNet>()?.addr();
    let udp = UdpSocket::bind(if ipv6 { "[::]:0" } else { "0.0.0.0:0" })?;
    udp.connect(dest)?;
    ensure!(udp.local_addr()?.ip() == source, "Unexpected DNS route");
    udp.set_read_timeout(Some(WAIT))?;
    ensure!(udp.send(query)? == query.len());
    let mut buffer = [0; 2048];
    let n = udp.recv(&mut buffer).context("UDP DNS response")?;
    let fake = answer(query, &buffer[..n]).context("UDP DNS answer")?;
    let mut tcp = TcpStream::connect_timeout(&dest, WAIT).context("TCP DNS connection")?;
    ensure!(tcp.local_addr()?.ip() == source);
    tcp.set_write_timeout(Some(WAIT))?;
    tcp.set_read_timeout(Some(WAIT))?;
    tcp.write_all(&(query.len() as u16).to_be_bytes())?;
    tcp.write_all(query)?;
    let mut len = [0; 2];
    tcp.read_exact(&mut len).context("TCP DNS header")?;
    let n = u16::from_be_bytes(len) as usize;
    ensure!(n <= buffer.len());
    tcp.read_exact(&mut buffer[..n])?;
    ensure!(
        answer(query, &buffer[..n])? == fake,
        "Inconsistent DNS answers"
    );
    Ok(())
}

fn answer(query: &[u8], reply: &[u8]) -> Result<IpAddr> {
    ensure!(
        reply.len() > query.len()
            && query.len() >= 17
            && reply[..2] == query[..2]
            && reply[2] & 0xfa == 0x80
            && reply[3] & 0xf == 0
            && reply[4..12] == [0, 1, 0, 1, 0, 0, 0, 0]
            && query[12..] == reply[12..query.len()]
    );
    let rr = &reply[query.len()..];
    let record = rr
        .strip_prefix(&[0xc0, 12])
        .or_else(|| rr.strip_prefix(&query[12..query.len() - 4]))
        .context("DNS owner")?;
    ensure!(record.len() == 14 && record[..4] == [0, 1, 0, 1] && record[8..10] == [0, 4]);
    let addr = IpAddr::from(<[u8; 4]>::try_from(&record[10..])?);
    ensure!(
        V4_POOL.parse::<IpNet>()?.contains(&addr) && !V4.parse::<IpNet>()?.trunc().contains(&addr)
    );
    Ok(addr)
}

#[test]
fn isolated_routes_exclude_every_other_network() -> Result<()> {
    for case in CASES {
        let adapter = case.settings()?;
        let cuts = adapter
            .route_exclude_address
            .iter()
            .map(|s| s.parse::<IpNet>())
            .collect::<Result<Vec<_>, _>>()?;
        if !case.auto {
            ensure!(cuts.is_empty());
            continue;
        }
        ensure!(cuts.len() == if case.ipv6 { 80 } else { 16 });
        for ip in [
            "0.0.0.0",
            "127.0.0.1",
            "198.17.255.255",
            "198.19.0.0",
            "255.255.255.255",
            "::",
            "::1",
            "fdfe:dcba:9875:ffff::",
            "fdfe:dcba:9876:1::",
            "ffff::",
        ] {
            let ip = ip.parse::<IpAddr>()?;
            ensure!(cuts.iter().any(|cut| cut.contains(&ip)) == (ip.is_ipv4() || case.ipv6));
        }
        for ip in [DNS4, DNS6] {
            let ip = ip.parse::<IpAddr>()?;
            ensure!(!cuts.iter().any(|cut| cut.contains(&ip)));
        }
    }
    Ok(())
}
