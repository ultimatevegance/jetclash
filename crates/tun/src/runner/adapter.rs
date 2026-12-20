//! Explicitly opted-in, isolated device checks. The only auto-routes are
//! the two reserved test pools. System DNS registration needs a separate
//! selection. There are no remote upstreams, user nodes or direct outbounds.
mod traffic;
use super::*;
use crate::hosted::{DNS4, DNS6, V4, V6};
use ipnet::IpNet;
use std::{
    io::{Read, Write},
    net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs},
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Case {
    stack: &'static str,
    auto: bool,
    ipv6: bool,
    strict: bool,
    dns: &'static str,
}

pub(crate) const CASES: &[Case] = &[
    Case {
        stack: "mixed",
        auto: false,
        ipv6: false,
        strict: false,
        dns: "disabled",
    },
    Case {
        stack: "mixed",
        auto: true,
        ipv6: false,
        strict: false,
        dns: "disabled",
    },
    Case {
        stack: "gvisor",
        auto: true,
        ipv6: true,
        strict: false,
        dns: "disabled",
    },
    Case {
        stack: "system",
        auto: true,
        ipv6: true,
        strict: true,
        dns: "disabled",
    },
    Case {
        stack: "mips",
        auto: true,
        ipv6: true,
        strict: false,
        dns: "disabled",
    },
];

const RESOLVERS: &[Case] = &[
    Case {
        dns: "",
        ..CASES[1]
    },
    Case {
        dns: "hijack",
        strict: true,
        ipv6: true,
        ..CASES[1]
    },
    Case {
        dns: "native",
        ..CASES[1]
    },
];

pub(crate) fn selected() -> Option<(&'static str, &'static [Case])> {
    let scope = option_env!("JETCLASH_TEST_SCOPE")?;
    if std::env::var("JETCLASH_TEST_SCOPE").ok()? != scope {
        return None;
    }
    match scope {
        "adapter" => Some((scope, CASES)),
        "resolver" => Some((scope, RESOLVERS)),
        _ => None,
    }
}

impl Case {
    pub(super) fn verify_traffic(self) -> Result<()> {
        ensure!(selected().is_some_and(|(_, cases)| cases.contains(&self)));
        if self.dns != "disabled" {
            system_resolver(self.ipv6).context("System DNS adoption")?;
        } else if self.auto {
            exchange(false).context("TUN IPv4")?;
            if self.ipv6 {
                exchange(true).context("TUN IPv6")?;
            }
        }
        Ok(())
    }

    pub(super) fn settings(self) -> Result<Adapter> {
        let mut cuts = Vec::new();
        if self.auto {
            cuts = exclusions(V4_POOL.parse()?)?;
            if self.ipv6 {
                cuts.extend(exclusions(V6_POOL.parse()?)?);
            }
        }
        let adapter = Adapter::settings(
            json!({"auto-route":self.auto, "strict-route":self.strict, "dns-mode":self.dns,
                "route-exclude-address":cuts, "dns-hijack":["any:53"]}),
            self.stack,
        )?;
        ensure!(
            adapter.registers_dns() == (self.dns != "disabled")
                && (!self.auto || !adapter.route_exclude_address.is_empty())
        );
        Ok(adapter)
    }

    pub(crate) fn run(self) -> Result<Vec<[bool; 2]>> {
        super::guard(if cfg!(windows) { "Windows" } else { "macOS" })?;
        ensure!(selected().is_some_and(|(_, cases)| cases.contains(&self)));
        let mut owners = Vec::new();
        exercise(self.settings()?, self.ipv6, |session, doc| {
            session.commit().context("Native activation")?;
            check(session, doc, true)?;
            self.verify_traffic()?;
            if self.strict {
                reconfigure(session, doc).context("Active rule reload")?;
                self.verify_traffic().context("Traffic after reload")?;
            }
            if self.auto && self.dns == "disabled" {
                owners =
                    traffic::run(session, doc, self.ipv6).context("TUN application traffic")?;
            }
            // Exercise a full lease renewal after activation.
            std::thread::sleep(Duration::from_millis(1300));
            check(session, doc, true).context("Active controller after heartbeat")
        })
        .with_context(|| format!("{self:?}"))?;
        Ok(owners)
    }

    pub(crate) fn report(self, owners: &[[bool; 2]]) -> Result<()> {
        let tested = self.auto && self.dns == "disabled";
        ensure!(
            owners.len()
                == if tested {
                    1 + usize::from(self.ipv6)
                } else {
                    0
                }
        );
        for (i, [tcp, udp]) in owners.iter().enumerate() {
            let family = if i == 0 { "IPv4" } else { "IPv6" };
            println!(
                "PASS: {} {family} TCP/UDP loopback SOCKS, rule and chain; process observed: tcp={tcp}, udp={udp}",
                self.stack
            );
        }
        println!("PASS: {self:?}");
        Ok(())
    }
}

fn read(session: &Session, path: &str) -> Result<Value> {
    let mut answer = session.access().request("GET", path, None, WAIT)?;
    ensure!(answer.status() == 200);
    Ok(serde_json::from_slice(&answer.body_mut().read_to_vec()?)?)
}

// Exercise real controller writes under an active lease. The only test
// group selects REJECT, including during a rule change and its rollback.
fn reconfigure(session: &Session, doc: &Value) -> Result<()> {
    let policy = Policy::check(doc)?;
    ensure!(policy.ipv6 && policy.adapter.strict_route);
    #[cfg(windows)]
    let identity = || crate::windows::network::observe(&policy);
    #[cfg(target_os = "macos")]
    let identity = || -> Result<u32> {
        let name = std::ffi::CString::new(policy.adapter.device.as_str())?;
        // SAFETY: read-only lookup of this test's terminated utun name.
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        ensure!(index != 0);
        Ok(index)
    };
    let original = identity()?;
    let access = session.access();
    let verify = |changed: bool, level: &str| -> Result<()> {
        let current = read(session, "/configs")?;
        ensure!(policy.matches(&current, true) && current["log-level"] == level);
        let rules = read(session, "/rules")?;
        let rules = rules["rules"].as_array().context("Missing active rules")?;
        ensure!(rules.len() == 1 + usize::from(changed));
        if changed {
            ensure!(rules[0]["payload"] == "changed.jetclash.test" && rules[0]["proxy"] == "Local");
        }
        ensure!(rules.last().is_some_and(|rule| rule["proxy"] == "REJECT"));
        ensure!(
            session.healthy() && identity()? == original,
            "Adapter was replaced"
        );
        Ok(())
    };
    verify(false, "silent").context("Initial policy")?;
    let response = access.request(
        "PATCH",
        "/configs",
        Some(json!({"log-level":"error"})),
        WAIT,
    )?;
    ensure!(response.status() == 204);
    verify(false, "error").context("Patched policy")?;
    let mut changed = doc.clone();
    changed["rules"] = json!(["DOMAIN,changed.jetclash.test,Local", "MATCH,REJECT"]);
    access.reload(changed.clone())?;
    verify(true, "silent").context("Replacement policy")?;
    // One refusal at the service boundary, one at the Mihomo parser.
    let mut other = changed.clone();
    other["tun"]["mtu"] = 1360.into();
    ensure!(Policy::check(&other)? != policy && access.reload(other).is_err());
    verify(true, "silent").context("Network change refused")?;
    changed["rules"] = json!(["INVALID-RULE,REJECT", "MATCH,REJECT"]);
    ensure!(Policy::check(&changed)? == policy && access.reload(changed).is_err());
    verify(true, "silent").context("Malformed rule refused")?;
    access.reload(doc.clone())?;
    verify(false, "silent").context("Restored policy")
}

pub(crate) fn enabled() -> bool {
    selected().is_some()
}

pub(super) fn interruption(dual: bool) -> Result<Case> {
    let (scope, cases) = selected().context("Missing VM network opt-in")?;
    let case = *cases
        .iter()
        .find(|case| case.auto && case.ipv6 == dual && case.strict == dual)
        .context("Missing interruption case")?;
    ensure!(case.settings()?.registers_dns() == (scope == "resolver"));
    Ok(case)
}

fn exchange(ipv6: bool) -> Result<()> {
    probe(ipv6, "ci", false).map(|_| ())
}

fn system_resolver(ipv6: bool) -> Result<()> {
    // Use the ordinary OS lookup first, with a fresh absolute name. A direct
    // query to the tunnel or a cached response cannot stand in for this test.
    let label = uuid::Uuid::new_v4().simple().to_string();
    let name = format!("{label}.jetclash.test.");
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let addresses = (name.as_str(), 80)
            .to_socket_addrs()
            .map(|list| list.map(|a| a.ip()).collect::<Vec<_>>());
        let _ = tx.send(addresses);
    });
    let addresses = rx
        .recv_timeout(Duration::from_secs(5))
        .context("Resolver timeout")??;
    let v4 = probe(false, &label, false)?;
    let v6 = ipv6.then(|| probe(true, &label, true)).transpose()?;
    // IPv4-only uplinks can suppress AAAA in getaddrinfo even with a
    // configured IPv6 tunnel. Check every returned address either way.
    ensure!(
        addresses.contains(&v4) && addresses.iter().all(|a| *a == v4 || Some(*a) == v6),
        "System lookup did not use the session's Fake IP pool"
    );
    Ok(())
}

fn probe(ipv6: bool, label: &str, aaaa: bool) -> Result<IpAddr> {
    ensure!((1..=63).contains(&label.len()) && label.bytes().all(|b| b.is_ascii_alphanumeric()));
    let mut bytes = b"\x72\x26\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00".to_vec();
    bytes.push(label.len() as u8);
    bytes.extend_from_slice(label.as_bytes());
    bytes.extend_from_slice(b"\x08jetclash\x04test\x00");
    bytes.extend_from_slice(&[0, if aaaa { 28 } else { 1 }, 0, 1]);
    let query = bytes.as_slice();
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
    Ok(fake)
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
    let question = &query[query.len() - 4..];
    ensure!(record.len() >= 10 && record[..4] == *question);
    let (addr, pool, link) = match question {
        [0, 1, 0, 1] if record[8..10] == [0, 4] => (
            IpAddr::from(<[u8; 4]>::try_from(&record[10..])?),
            V4_POOL,
            V4,
        ),
        [0, 28, 0, 1] if record[8..10] == [0, 16] => (
            IpAddr::from(<[u8; 16]>::try_from(&record[10..])?),
            V6_POOL,
            V6,
        ),
        _ => anyhow::bail!("Unexpected DNS record"),
    };
    ensure!(
        pool.parse::<IpNet>()?.contains(&addr) && !link.parse::<IpNet>()?.trunc().contains(&addr)
    );
    Ok(addr)
}

#[test]
fn only_matching_dns_records_from_the_fake_pools_count() -> Result<()> {
    for (kind, fake, link, outside) in [
        (1, "198.18.0.4", DNS4, "198.19.0.4"),
        (28, "fdfe:dcba:9876::4", DNS6, "fdfe:dcba:9877::4"),
    ] {
        let mut query =
            b"\x72\x26\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x02ci\x08jetclash\x04test\x00"
                .to_vec();
        query.extend([0, kind, 0, 1]);
        let reply = |address: &str, compressed| -> Result<Vec<u8>> {
            let mut message = query.clone();
            message[2] |= 0x80;
            message[7] = 1;
            if compressed {
                message.extend([0xc0, 12]);
            } else {
                message.extend(&query[12..query.len() - 4]);
            }
            let data = match address.parse()? {
                IpAddr::V4(ip) => ip.octets().to_vec(),
                IpAddr::V6(ip) => ip.octets().to_vec(),
            };
            message.extend([0, kind, 0, 1, 0, 0, 0, 1, 0, data.len() as u8]);
            message.extend(data);
            Ok(message)
        };
        for compressed in [false, true] {
            let message = reply(fake, compressed)?;
            ensure!(answer(&query, &message)? == fake.parse::<IpAddr>()?);
            for end in 0..message.len() {
                ensure!(answer(&query, &message[..end]).is_err());
            }
            for i in [
                0,
                3,
                7,
                14,
                query.len(),
                message.len() - 1 - if kind == 1 { 4 } else { 16 },
            ] {
                let mut changed = message.clone();
                changed[i] ^= 1;
                ensure!(answer(&query, &changed).is_err());
            }
            for bad in [link, outside] {
                ensure!(answer(&query, &reply(bad, compressed)?).is_err());
            }
        }
    }
    Ok(())
}

#[test]
fn isolated_routes_exclude_every_other_network() -> Result<()> {
    for case in CASES.iter().chain(RESOLVERS) {
        let adapter = case.settings()?;
        ensure!(adapter.registers_dns() == RESOLVERS.contains(case));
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
