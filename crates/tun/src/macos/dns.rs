//! Check what configd actually published for ordinary system DNS. A successful
//! write of a temporary service key does not imply a usable default resolver.
//! Run scutil only in the unprivileged desktop and never issue a DNS request.
use crate::utility::run;
use anyhow::{Context, Result, ensure};
use std::{
    io,
    net::IpAddr,
    os::unix::fs::MetadataExt,
    process::Command,
    time::{Duration, Instant},
};

mod wake;
use wake::{Clocks, WakeWindow};

const SCUTIL: &str = "/usr/sbin/scutil";
const TUN_DNS: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(198, 18, 0, 2));
// configd's dnsinfo.h: a second catch-all makes this otherwise implicit
// priority visible. An explicitly configured priority must never change.
const DEFAULT_SEARCH_ORDER: u32 = 200_000;
const READ_LIMIT: Duration = Duration::from_millis(750);
const SETTLE: Duration = Duration::from_secs(2);
const INTERVAL: Duration = Duration::from_secs(5);
const UNCONFIRMED: &str = "Could not verify macOS system DNS";
// Only the standard Bonjour and link-local reverse lookup zones are
// expected to use multicast when the ordinary uplink disappears.
const MDNS_ZONES: [&str; 6] = [
    "local",
    "254.169.in-addr.arpa",
    "8.e.f.ip6.arpa",
    "9.e.f.ip6.arpa",
    "a.e.f.ip6.arpa",
    "b.e.f.ip6.arpa",
];

#[derive(Default)]
struct Resolver<'a> {
    domain: Option<&'a str>,
    flags: Option<&'a str>,
    order: Option<u32>,
    reachable: Option<bool>,
    special: bool,
    options: Option<&'a str>,
    count: usize,
    target: u8,
    search: Vec<&'a str>,
}

impl<'a> Resolver<'a> {
    fn field(&mut self, line: &'a str) -> Option<()> {
        let (key, value) = line.strip_prefix("  ")?.split_once(':')?;
        let key = key.trim_end();
        let value = value.trim();
        match key {
            "domain" if self.domain.is_none() && !value.is_empty() => self.domain = Some(value),
            "flags" if self.flags.is_none() => self.flags = Some(value),
            "order" if self.order.is_none() => self.order = Some(value.parse().ok()?),
            "reach" if self.reachable.is_none() => {
                let bits = value.split_whitespace().next()?.strip_prefix("0x")?;
                if bits.len() != 8 {
                    return None;
                }
                // SCNetworkReachability: reachable, no connection required.
                self.reachable = Some(u32::from_str_radix(bits, 16).ok()? & 6 == 2);
            }
            "if_index" | "service_identifier" => self.special = true,
            "options" if self.options.is_none() => self.options = Some(value),
            "port" => self.special |= value != "53",
            "timeout" => {}
            _ if key.starts_with("sortaddr[") => {}
            _ if key == format!("search domain[{}]", self.search.len()) && !value.is_empty() => {
                self.search.push(value)
            }
            _ if key == format!("nameserver[{}]", self.count) => {
                let addr: IpAddr = value.split('%').next()?.parse().ok()?;
                if addr.to_canonical() == TUN_DNS {
                    self.special |= self.target & 1 != 0;
                    self.target |= 1;
                    self.special |= value != "198.18.0.2";
                } else if addr.to_string() == crate::hosted::DNS6 {
                    self.special |= self.target & 2 != 0 || value.contains('%');
                    self.target |= 2;
                }
                self.count += 1;
            }
            _ => return None,
        }
        Some(())
    }
}

// Retain the original default resolver only in memory. Never log it or write
// it back over another owner's settings, including after a network change.
#[derive(PartialEq, Eq)]
struct DefaultResolver {
    fields: String,
    search: Vec<String>,
    order: Option<u32>,
}

struct Snapshot {
    default: DefaultResolver,
    managed: Option<bool>,
}

// A live tunnel can briefly be the only unicast resolver after system sleep.
// This is never a baseline, evidence of initial publication, or proof of removal.
enum Observation {
    Complete(Snapshot),
    TunnelOnly { ipv6: bool, search: Vec<String> },
}

fn parse(text: &str) -> Option<Snapshot> {
    match observation(text)? {
        Observation::Complete(snapshot) => Some(snapshot),
        Observation::TunnelOnly { .. } => None,
    }
}

impl Snapshot {
    fn active(&self, original: &DefaultResolver, ipv6: bool) -> bool {
        self.managed == Some(ipv6)
            && self.default.fields == original.fields
            && self.default.search == original.search
            && self.default.order == Some(original.order.unwrap_or(DEFAULT_SEARCH_ORDER))
    }

    fn restored(&self, original: &DefaultResolver) -> bool {
        self.managed.is_none() && self.default == *original
    }
}

// scutil lists separate groups for normal, interface-scoped and per-service
// queries. Within a group mDNSResponder prefers the longest domain match,
// then the lowest search order. The resolver number isn't its priority.
fn observation(text: &str) -> Option<Observation> {
    if !text.ends_with('\n') || text.contains('\0') {
        return None;
    }
    let mut lines = text.lines().filter(|line| !line.is_empty()).peekable();
    if lines.next()? != "DNS configuration" {
        return None;
    }
    let mut group = 0;
    let mut index = 0;
    let mut managed = None;
    let mut managed_aaaa = false;
    let mut implicit = false;
    let mut other_resolver = false;
    let mut ordinary = None;
    let mut search = None;
    while let Some(line) = lines.next() {
        let section = match line {
            "DNS configuration (for scoped queries)" => 1,
            "DNS configuration (for service-specific queries)" => 2,
            _ => 0,
        };
        if section != 0 {
            if section <= group || index == 0 {
                return None;
            }
            group = section;
            index = 0;
            continue;
        }
        index += 1;
        if line != format!("resolver #{index}") {
            return None;
        }
        let mut r = Resolver::default();
        let fields = lines.clone();
        while let Some(line) = lines.next_if(|line| line.starts_with("  ")) {
            r.field(line)?;
        }
        let flags = r.flags?;
        let reachable = r.reachable?;
        let global = group == 0 && r.domain.is_none_or(|v| v == ".");
        // dns_configuration_set moves the complete search list to the
        // highest-priority default. Compare the list regardless of its owner.
        if !r.search.is_empty() {
            if global {
                if search.replace(r.search).is_some() {
                    return None;
                }
            } else {
                other_resolver = true;
            }
        }
        if r.target != 0 {
            // configd can suppress AAAA questions on an IPv4-only uplink
            // while still publishing both tunnel server addresses. Check
            // transport families independently of the requested record types.
            managed_aaaa = match flags {
                "Supplemental" | "Supplemental, Request A records" => false,
                "Supplemental, Request A records, Request AAAA records" => true,
                _ => return None,
            };
            let ipv6 = r.target == 3;
            if managed.is_some()
                || !global
                || r.domain.is_some()
                || r.special
                || r.options.is_some()
                || r.target != if ipv6 { 3 } else { 1 }
                || r.count != if ipv6 { 2 } else { 1 }
                || r.order.is_some_and(|order| order != 1)
                || !reachable
            {
                return None;
            }
            // With no primary service configd can omit the sole default's
            // order and request flags. Never accept that alongside an uplink.
            implicit = r.order.is_none() || flags == "Supplemental";
            managed = Some(ipv6);
        } else if global {
            if ordinary.is_some()
                || r.count == 0
                || !matches!(
                    flags,
                    "Request A records" | "Request A records, Request AAAA records"
                )
                || !reachable
                || r.order.is_some_and(|order| order <= 1)
            {
                return None;
            }
            let original = fields
                .take_while(|field| field.starts_with("  "))
                .filter(|field| {
                    !field.starts_with("  search domain[") && !field.starts_with("  order ")
                })
                .collect::<Vec<_>>()
                .join("\n");
            ordinary = Some((
                r.order,
                original,
                flags == "Request A records, Request AAAA records",
            ));
        } else if group != 0
            || !r.domain.is_some_and(|d| MDNS_ZONES.contains(&d))
            || r.options != Some("mdns")
            || r.count != 0
            || r.special
            || !matches!(
                flags,
                "" | "Request A records"
                    | "Request AAAA records"
                    | "Request A records, Request AAAA records"
            )
        {
            other_resolver = true;
        }
    }
    if index == 0 {
        return None;
    }
    let search = search
        .unwrap_or_default()
        .into_iter()
        .map(str::to_owned)
        .collect();
    let Some((order, fields, ordinary_aaaa)) = ordinary else {
        return (!other_resolver).then_some(Observation::TunnelOnly {
            ipv6: managed?,
            search,
        });
    };
    // scutil omits order when it is zero. configd can omit it on a lone
    // default, but zero beats our order 1 if both defaults are published.
    // If the original resolver can receive AAAA, the managed one must too.
    if implicit || (managed.is_some() && (order.is_none() || ordinary_aaaa && !managed_aaaa)) {
        return None;
    }
    let default = DefaultResolver {
        fields,
        order,
        search,
    };
    Some(Observation::Complete(Snapshot { default, managed }))
}

fn sample(timeout: Duration) -> Result<String> {
    let meta = std::fs::symlink_metadata(SCUTIL)?;
    ensure!(
        meta.is_file() && meta.uid() == 0 && meta.mode() & 0o022 == 0,
        UNCONFIRMED
    );
    let (status, text) = run(Command::new(SCUTIL).arg("--dns"), timeout)?;
    ensure!(status == 0, UNCONFIRMED);
    Ok(text)
}

fn read(timeout: Duration) -> Option<Snapshot> {
    parse(&sample(timeout).ok()?)
}

fn settle(budget: Duration, mut probe: impl FnMut(Duration) -> bool) -> Result<()> {
    let deadline = Instant::now() + budget;
    let mut delay = Duration::from_millis(40);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        ensure!(!left.is_zero(), UNCONFIRMED);
        if probe(left.min(READ_LIMIT)) && Instant::now() < deadline {
            return Ok(());
        }
        std::thread::sleep(delay.min(deadline.saturating_duration_since(Instant::now())));
        delay = (delay * 2).min(Duration::from_millis(300));
    }
}

pub(super) struct Audit {
    ipv6: bool,
    original: DefaultResolver,
    next: Option<Instant>,
    wake: Option<WakeWindow>,
}

impl Audit {
    pub(super) fn prepare(ipv6: bool) -> Result<Self> {
        let Some(snapshot) = read(READ_LIMIT) else {
            anyhow::bail!(UNCONFIRMED);
        };
        ensure!(snapshot.managed.is_none(), UNCONFIRMED);
        Ok(Self {
            ipv6,
            original: snapshot.default,
            next: None,
            wake: None,
        })
    }

    pub(super) fn before_commit(&mut self) -> Result<()> {
        self.before_with(read)
    }

    fn before_with(&mut self, mut sample: impl FnMut(Duration) -> Option<Snapshot>) -> Result<()> {
        // Starting the service core may have taken several seconds.
        ensure!(
            sample(READ_LIMIT).is_some_and(|s| s.restored(&self.original)),
            UNCONFIRMED
        );
        // A timeout can mean the daemon published the resolver but its reply
        // went missing. Require a removal check even on that path.
        self.next = Some(Instant::now());
        self.wake = None;
        Ok(())
    }

    pub(super) fn published(&mut self) -> Result<()> {
        ensure!(self.next.is_some(), UNCONFIRMED);
        settle(SETTLE, |timeout| {
            read(timeout).is_some_and(|s| s.active(&self.original, self.ipv6))
        })?;
        self.next = Some(Instant::now() + INTERVAL);
        self.wake = Some(WakeWindow::new(Clocks::read()));
        Ok(())
    }

    pub(super) fn check(&mut self) -> Result<()> {
        self.check_with(Instant::now(), Clocks::read, sample)
    }

    fn check_with(
        &mut self,
        now: Instant,
        mut clocks: impl FnMut() -> Option<Clocks>,
        mut observe: impl FnMut(Duration) -> Result<String>,
    ) -> Result<()> {
        if let Some(window) = &mut self.wake {
            window.advance(clocks());
        }
        if self.next.is_some_and(|time| now >= time) {
            // Retry a failed read once, within this heartbeat. Never retry a
            // parsed mismatch or an ambiguous/unsafe resolver configuration.
            let deadline = Instant::now() + READ_LIMIT * 2;
            let text = observe(READ_LIMIT).or_else(|error| {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if !remaining.is_zero()
                    && error.downcast_ref::<io::Error>().is_some_and(|e| {
                        matches!(
                            e.kind(),
                            io::ErrorKind::TimedOut
                                | io::ErrorKind::Interrupted
                                | io::ErrorKind::WouldBlock
                        )
                    })
                {
                    observe(remaining.min(READ_LIMIT))
                } else {
                    Err(error)
                }
            })?;
            let observed = observation(&text).context(UNCONFIRMED)?;
            ensure!(Instant::now() < deadline, UNCONFIRMED);
            let waiting = matches!(observed, Observation::TunnelOnly { .. });
            self.next = Some(match observed {
                Observation::Complete(snapshot) => {
                    ensure!(snapshot.active(&self.original, self.ipv6), UNCONFIRMED);
                    now + INTERVAL
                }
                Observation::TunnelOnly { ipv6, search } => {
                    // Each check follows a fresh service attestation of the
                    // interface, routes and exact reserved DNS registration.
                    // Keep the original baseline; recheck every heartbeat
                    // without blocking Stop or extending the wake deadline.
                    ensure!(
                        self.wake
                            .as_ref()
                            .is_some_and(|window| window.covers_sample(clocks()))
                            && ipv6 == self.ipv6
                            && (search.is_empty() || search == self.original.search),
                        UNCONFIRMED
                    );
                    now
                }
            });
            if let Some(window) = &mut self.wake {
                window.waiting_for_uplink = waiting;
            }
        }
        Ok(())
    }

    pub(super) fn removed(&mut self) -> Result<()> {
        if self.next.is_some() {
            settle(SETTLE, |timeout| {
                read(timeout).is_some_and(|snapshot| snapshot.restored(&self.original))
            })?;
            self.next = None;
            self.wake = None;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "DNS configuration\n\nresolver #1\n  nameserver[0] : 192.0.2.1\n  flags    : Request A records\n  reach    : 0x00000002 (Reachable)\n";
    const OURS: &str = "resolver #2\n  search domain[0] : lab.test\n  nameserver[0] : 198.18.0.2\n  nameserver[1] : fdfe:dcba:9876::2\n  flags    : Supplemental, Request A records, Request AAAA records\n  reach    : 0x00000002 (Reachable)\n  order    : 1\n";
    const SCOPED: &str = "\nDNS configuration (for scoped queries)\n\nresolver #1\n  nameserver[0] : fe80::1%en0\n  if_index : 4 (en0)\n  flags    : Scoped, Request A records\n  reach    : 0x00000002 (Reachable)\n";
    const ORDER: &str = "  order    : 200000\n";
    const SEARCH: &str = "  search domain[0] : lab.test\n";

    fn clocks(awake: u64, asleep: u64) -> Option<Clocks> {
        let continuous = Duration::from_millis(awake + asleep);
        Some(Clocks {
            before: continuous,
            uptime: Duration::from_millis(awake),
            after: continuous,
        })
    }

    fn clock(awake: u64, asleep: u64) -> impl FnMut() -> Option<Clocks> {
        move || clocks(awake, asleep)
    }

    fn running(now: Instant) -> Audit {
        Audit {
            ipv6: true,
            original: parse(BASE).unwrap().default,
            next: Some(now),
            wake: Some(WakeWindow::new(clocks(0, 0))),
        }
    }

    fn tunnel_only() -> String {
        format!(
            "DNS configuration\n\n{}",
            OURS.replace("#2", "#1").replace(SEARCH, "")
        )
    }

    // Without a primary service, configd can omit the first resolver's order
    // and query flags while retaining all six Bonjour zones. No scoped group.
    fn sleeping_uplink() -> String {
        let mut text = tunnel_only()
            .replace("  order    : 1\n", "")
            .replace(", Request A records, Request AAAA records", "");
        for (number, zone) in [
            (2, "local"),
            (3, "254.169.in-addr.arpa"),
            (4, "8.e.f.ip6.arpa"),
            (5, "9.e.f.ip6.arpa"),
            (6, "a.e.f.ip6.arpa"),
            (7, "b.e.f.ip6.arpa"),
        ] {
            let order = 300_000 + (number - 2) * 200;
            text.push_str(&format!(
                "\nresolver #{number}\n  domain   : {zone}\n  options  : mdns\n  timeout  : 5\n  flags    : \n  reach    : 0x00000000 (Not Reachable)\n  order    : {order}\n"
            ));
        }
        text
    }

    #[test]
    fn wake_keeps_the_verified_tunnel_while_the_same_uplink_returns() {
        let active = format!("{BASE}{ORDER}{}{SCOPED}", OURS.replace(SEARCH, ""));
        let gap = sleeping_uplink();
        assert!(parse(&gap).is_none());
        for (sleep, lost, back) in [(181_000, 8_450, 77_050), (4_000, 8_662, 76_889)] {
            let now = Instant::now();
            let mut audit = running(now);
            let mut gap_checks = 0;
            for ms in (0..=95_000).step_by(1_000) {
                let result =
                    audit.check_with(now + Duration::from_millis(ms), clock(ms, sleep), |_| {
                        if (lost..back).contains(&ms) {
                            gap_checks += 1;
                            Ok(gap.clone())
                        } else {
                            Ok(active.clone())
                        }
                    });
                assert!(result.is_ok(), "valid tunnel was revoked {ms}ms after wake");
            }
            assert_eq!(gap_checks, (back - 10_000_u64).div_ceil(1_000));
            assert!(parse(BASE).unwrap().restored(&audit.original));
        }
    }

    #[test]
    fn wake_keeps_the_original_search_list_for_recovery() {
        let now = Instant::now();
        let mut audit = running(now);
        let before = format!("{BASE}{SEARCH}");
        audit.original = parse(&before).unwrap().default;
        let gap = sleeping_uplink();
        let with_search = gap.replacen("resolver #1\n", &format!("resolver #1\n{SEARCH}"), 1);
        for (ms, output) in [
            (1_000, with_search),
            (2_000, gap),
            (3_000, format!("{BASE}{ORDER}{OURS}{SCOPED}")),
        ] {
            audit
                .check_with(now, clock(ms, 4_000), |_| Ok(output.clone()))
                .unwrap();
        }
        assert!(parse(&before).unwrap().restored(&audit.original));
        assert!(!parse(BASE).unwrap().restored(&audit.original));
        let changed = format!("{BASE}{ORDER}{}", OURS.replace("lab.test", "other.test"));
        assert!(
            audit
                .check_with(now + INTERVAL, clock(8_000, 4_000), |_| Ok(changed.clone()))
                .is_err()
        );
    }

    #[test]
    fn only_the_sole_attested_tunnel_can_survive_a_wake_gap() {
        let now = Instant::now();
        let gap = tunnel_only();
        let implicit = gap
            .replace("  order    : 1\n", "")
            .replace(", Request A records, Request AAAA records", "");
        let mdns = "resolver #2\n  domain   : local\n  options  : mdns\n  timeout  : 5\n  flags    : Request A records\n  reach    : 0x00000000 (Not Reachable)\n  order    : 300000\n";
        let v4 = implicit.replace("  nameserver[1] : fdfe:dcba:9876::2\n", "");
        for (ipv6, text) in [(true, &gap), (true, &implicit), (false, &v4)] {
            let text = format!("{text}{mdns}");
            // Neither a starting session nor a recovery audit may use this.
            assert!(parse(&text).is_none());
            let mut audit = running(now);
            audit.ipv6 = ipv6;
            assert!(audit.before_with(|_| parse(&text)).is_err());
            audit
                .check_with(now, clock(1_000, 4_000), |_| Ok(text.clone()))
                .unwrap();
            audit.ipv6 = !ipv6;
            assert!(
                audit
                    .check_with(now, clock(2_000, 4_000), |_| Ok(text.clone()))
                    .is_err()
            );
        }

        let active = format!("{BASE}{ORDER}{}", OURS.replace(SEARCH, ""));
        for invalid in [
            String::new(),
            BASE.to_owned(),
            gap.replace("198.18.0.2", "192.0.2.2"),
            gap.replace("fdfe:dcba:9876::2", "192.0.2.2"),
            gap.replace("0x00000002", "0x00000000"),
            gap.replace("order    : 1", "order    : 2"),
            gap.replace("Supplemental, ", ""),
            gap.replace("resolver #1", "resolver #2"),
            format!("{gap}{SEARCH}"),
            format!("{gap}{SCOPED}"),
            format!("{gap}{mdns}  nameserver[0] : 192.0.2.3\n"),
            format!("{gap}{mdns}  options  : other\n  options  : mdns\n"),
            format!("{gap}{mdns}  if_index : 4 (en0)\n"),
            format!("{gap}{}", mdns.replace("local", "example.com")),
            format!("{gap}{}", mdns.replace("local", "not.local")),
            format!("{gap}{}", OURS.replace(SEARCH, "")),
            format!("{gap}  if_index : 4 (en0)\n"),
            format!("{gap}  port     : 5353\n"),
            active.replace("192.0.2.1", "192.0.2.2"),
            active.replace("  order    : 1\n", ""),
            active.replace(
                "Supplemental, Request A records, Request AAAA records",
                "Supplemental",
            ),
        ] {
            let mut audit = running(now);
            audit
                .check_with(now, clock(1_000, 4_000), |_| Ok(gap.clone()))
                .unwrap();
            let mut reads = 0;
            let result = audit.check_with(now, clock(2_000, 4_000), |_| {
                reads += 1;
                Ok(invalid.clone())
            });
            assert!(result.is_err(), "accepted unsafe DNS: {invalid}");
            assert_eq!(reads, 1);
        }
    }

    #[test]
    fn a_second_sleep_during_the_dns_read_cannot_outlive_the_deadline() {
        let now = Instant::now();
        for end in [None, clocks(9_001, 85_000), clocks(8_999, 4_000)] {
            let mut times = [clocks(9_000, 4_000), end].into_iter();
            let result =
                running(now).check_with(now, || times.next().unwrap(), |_| Ok(tunnel_only()));
            assert!(result.is_err(), "accepted a stale tunnel-only observation");
        }
    }

    #[test]
    fn missing_uplink_requires_a_recent_wake_and_cannot_extend_its_own_deadline() {
        let now = Instant::now();
        for clock in [
            None,
            clocks(9_000, 0),
            clocks(9_000, 499),
            clocks(90_000, 4_000),
        ] {
            assert!(
                running(now)
                    .check_with(now, || clock, |_| Ok(tunnel_only()))
                    .is_err()
            );
        }
        let mut audit = running(now);
        audit.wake = None;
        assert!(
            audit
                .check_with(now, clock(9_000, 4_000), |_| Ok(tunnel_only()))
                .is_err()
        );
        for end in [
            None,
            clocks(9_000, 3_000),
            clocks(90_000, 4_000),
            clocks(80_000, 14_000),
        ] {
            let mut audit = running(now);
            for ms in [9_000, 30_000, 79_000] {
                audit
                    .check_with(now, clock(ms, 4_000), |_| Ok(tunnel_only()))
                    .unwrap();
            }
            assert!(
                audit
                    .check_with(now, || end, |_| Ok(tunnel_only()))
                    .is_err()
            );
        }
    }

    #[test]
    fn a_later_sleep_can_start_a_fresh_window_after_verified_recovery() {
        let now = Instant::now();
        let mut audit = running(now);
        audit
            .check_with(now, clock(1_000, 4_000), |_| Ok(tunnel_only()))
            .unwrap();
        audit
            .check_with(now, clock(2_000, 4_000), |_| {
                Ok(format!("{BASE}{ORDER}{}", OURS.replace(SEARCH, "")))
            })
            .unwrap();
        let next = now + INTERVAL;
        audit
            .check_with(next, clock(7_000, 200_000), |_| Ok(tunnel_only()))
            .unwrap();
    }

    #[test]
    fn sleep_keeps_one_lease_and_never_blocks_stop_or_hides_drift() -> Result<()> {
        use crate::hosted::tests::replay_dns;
        use std::cell::RefCell;

        for (mode, ticks, interrupted, restored) in [
            ("resume", 5, false, true),
            ("stop-during-gap", 2, false, false),
            ("new-network", 4, true, false),
            ("expired", 4, true, false),
        ] {
            let now = Instant::now();
            let audit = RefCell::new(running(now));
            let active = format!("{BASE}{ORDER}{}", OURS.replace(SEARCH, ""));
            replay_dns(
                move |tick| {
                    if tick == 0 {
                        return parse(&active)
                            .unwrap()
                            .active(&audit.borrow().original, true);
                    }
                    let ms = match tick {
                        1 => 5_000,
                        2 => 10_000,
                        3 => 76_000,
                        4 if mode == "expired" => 90_000,
                        4 => 78_000,
                        _ => 95_000,
                    };
                    audit
                        .borrow_mut()
                        .check_with(now + Duration::from_millis(ms), clock(ms, 4_000), |_| {
                            Ok(match tick {
                                2 | 3 => tunnel_only(),
                                4 if mode == "expired" => tunnel_only(),
                                4 if mode == "new-network" => {
                                    active.replace("192.0.2.1", "192.0.2.2")
                                }
                                _ => active.clone(),
                            })
                        })
                        .is_ok()
                },
                ticks,
                interrupted,
                restored,
            )?;
        }
        Ok(())
    }

    #[test]
    fn slow_clock_reads_and_scheduling_delays_do_not_grant_wake_time() {
        let mut window = WakeWindow::new(clocks(0, 0));
        let mut stalled = clocks(1_000, 0).unwrap();
        stalled.after += Duration::from_secs(2);
        for tick in [
            Some(stalled),
            clocks(4_000, 0),
            clocks(400_000, 0),
            None,
            clocks(401_000, 4_000),
            clocks(402_000, 4_000),
        ] {
            window.advance(tick);
            assert!(!window.covers_sample(tick));
        }
    }

    #[test]
    fn only_transient_read_errors_get_one_retry_before_renewal() {
        let current = format!("{BASE}{ORDER}{}", OURS.replace(SEARCH, ""));
        for (mode, expected_reads, accepted) in [
            ("timeout", 2, true),
            ("interrupted", 2, true),
            ("repeat", 2, false),
            ("drift-after-timeout", 2, false),
            ("missing", 1, false),
            ("drift", 1, false),
            ("invalid", 1, false),
            ("denied", 1, false),
        ] {
            let due = Instant::now();
            let mut audit = running(due);
            let mut reads = 0;
            let result = audit.check_with(due, clock(0, 0), |timeout| {
                assert!(!timeout.is_zero() && timeout <= READ_LIMIT);
                reads += 1;
                match (mode, reads) {
                    ("timeout" | "drift-after-timeout", 1) | ("repeat", _) => {
                        Err(io::Error::from(io::ErrorKind::TimedOut).into())
                    }
                    ("interrupted", 1) => Err(io::Error::from(io::ErrorKind::Interrupted).into()),
                    ("denied", 1) => Err(io::Error::from(io::ErrorKind::PermissionDenied).into()),
                    ("missing", 1) => Ok(BASE.to_owned()),
                    ("drift" | "drift-after-timeout", _) => {
                        Ok(current.replace("192.0.2.1", "192.0.2.2"))
                    }
                    ("invalid", 1) => Ok("truncated".to_owned()),
                    _ => Ok(current.clone()),
                }
            });
            assert_eq!(reads, expected_reads, "{mode}");
            assert_eq!(result.is_ok(), accepted, "{mode}");
            assert_eq!(audit.next.unwrap() > due, accepted, "{mode}");
            if accepted {
                audit
                    .check_with(due, clock(0, 0), |_| panic!("audit interval ignored"))
                    .unwrap();
            }
        }
    }

    #[test]
    fn transport_families_and_uplink_question_types_are_independent() {
        for uplink in [false, true] {
            let base = if uplink {
                BASE.replace(
                    "Request A records",
                    "Request A records, Request AAAA records",
                )
            } else {
                BASE.to_owned()
            };
            let original = parse(&base).unwrap().default;
            for transport in [false, true] {
                for aaaa in [false, true] {
                    let mut resolver = OURS.replace(SEARCH, "");
                    if !aaaa {
                        resolver = resolver.replace(", Request AAAA records", "");
                    }
                    if !transport {
                        resolver = resolver.replace("  nameserver[1] : fdfe:dcba:9876::2\n", "");
                    }
                    let snapshot = parse(&format!("{base}{ORDER}{resolver}"));
                    if uplink && !aaaa {
                        assert!(snapshot.is_none());
                    } else {
                        let active = snapshot.unwrap();
                        assert!(active.active(&original, transport));
                        assert!(!active.active(&original, !transport));
                    }
                }
            }
        }
    }

    #[test]
    fn only_configd_search_relocation_and_automatic_order_are_allowed() {
        let base = BASE.replace("  nameserver", &format!("{SEARCH}  nameserver"));
        let original = parse(&base).unwrap().default;
        let active = format!("{BASE}{ORDER}{OURS}{SCOPED}");
        assert!(parse(&active).unwrap().active(&original, true));
        assert!(!parse(&active).unwrap().active(&original, false));
        let explicit = parse(&format!("{base}  order    : 700\n")).unwrap().default;
        let custom = active.replace("200000", "700");
        assert!(parse(&custom).unwrap().active(&explicit, true));
        assert!(!parse(&active).unwrap().active(&explicit, true));
        assert!(!parse(&custom).unwrap().active(&original, true));
        assert!(
            !parse(&format!("{base}{ORDER}"))
                .unwrap()
                .restored(&original)
        );
        for changed in [
            active.replace("192.0.2.1", "192.0.2.99"),
            active.replace("lab.test", "other.test"),
            active.replace(SEARCH, ""),
            active.replacen(
                "Request A records",
                "Request A records, Request AAAA records",
                1,
            ),
            active.replacen("  flags", "  port     : 5353\n  flags", 1),
            active.replacen("  flags", "  nameserver[1] : 192.0.2.99\n  flags", 1),
        ] {
            assert!(!parse(&changed).unwrap().active(&original, true));
        }
        assert!(parse(&format!("{base}{ORDER}{OURS}")).is_none());
        assert!(parse(&active.replace("domain[0]", "domain[1]")).is_none());
    }

    #[test]
    fn system_dns_is_distinct_from_scoped_and_private_domains() {
        let private = "resolver #3\n  domain   : internal.test\n  nameserver[0] : 192.0.2.2\n  flags    : Supplemental, Request A records\n  reach    : 0x00000002 (Reachable)\n  order    : 1\n";
        let text = format!("{BASE}{ORDER}{OURS}{private}{SCOPED}");
        assert_eq!(parse(&text).unwrap().managed, Some(true));
        let v4 = text
            .replace(", Request AAAA records", "")
            .replace("  nameserver[1] : fdfe:dcba:9876::2\n", "");
        assert_eq!(parse(&v4).unwrap().managed, Some(false));
        let baseline = format!("{BASE}{SCOPED}");
        let original = parse(&baseline).unwrap().default;
        assert!(parse(&baseline).unwrap().restored(&original));
        assert!(!parse(&text).unwrap().restored(&original));
        assert!(
            !parse(&baseline.replace("192.0.2.1", "192.0.2.2"))
                .unwrap()
                .restored(&original)
        );
        assert!(parse(&baseline.replace("192.0.2.1", "198.18.0.2")).is_none());
        assert!(parse(&baseline.replace("0x00000002", "0x00000000")).is_none());
        for section in ["scoped", "service-specific"] {
            let text = format!(
                "{BASE}{ORDER}\nDNS configuration (for {section} queries)\n{}",
                OURS.replace("#2", "#1")
            );
            assert!(parse(&text).is_none());
        }
    }

    #[test]
    fn only_a_strictly_preferred_catch_all_can_win() {
        for priority in ["", "  order    : 0\n", "  order    : 1\n"] {
            assert!(parse(&format!("{BASE}{priority}{OURS}")).is_none());
        }
        let preferred = OURS.replace("#2", "#1");
        let other = BASE
            .strip_prefix("DNS configuration\n\n")
            .unwrap()
            .replace("#1", "#2");
        let first = format!("DNS configuration\n\n{preferred}{other}{ORDER}");
        assert_eq!(parse(&first).unwrap().managed, Some(true));
        assert!(parse(&first.replace(ORDER, "")).is_none());
        let without_default = format!("DNS configuration\n\n{preferred}{SCOPED}");
        assert!(parse(&without_default).is_none());
    }

    #[test]
    fn delayed_publication_and_unconfirmed_removal_are_bounded() {
        let mut reads = 0;
        assert!(
            settle(SETTLE, |limit| {
                reads += 1;
                assert!(limit <= READ_LIMIT);
                reads == 2
            })
            .is_ok()
        );
        assert_eq!(reads, 2);
        assert!(settle(Duration::ZERO, |_| panic!("expired")).is_err());
        let mut audit = Audit {
            ipv6: true,
            next: None,
            wake: None,
            original: parse(BASE).unwrap().default,
        };
        assert!(audit.removed().is_ok()); // no publication attempted
        assert!(
            audit
                .before_with(|_| parse(&BASE.replace("192.0.2.1", "192.0.2.2")),)
                .is_err()
        );
        assert!(audit.next.is_none());
        audit.before_with(|_| parse(BASE)).unwrap();
        assert!(audit.next.is_some()); // cleanup remains mandatory
    }

    #[test]
    fn ambiguous_malformed_or_unreachable_is_never_active() {
        for value in [
            OURS.replace("order    : 1", "order    : 10"),
            OURS.replace("0x00000002", "0x00000000"),
            OURS.replace("0x00000002", "0x00000006"),
            OURS.replace("Supplemental, ", ""),
            OURS.replace("Request A records", "Scoped"),
            OURS.replace("198.18.0.2", "198.18.0.20"),
            OURS.replace("198.18.0.2", "::ffff:198.18.0.2"),
            OURS.replace("fdfe:dcba:9876::2", "fdfe:dcba:9876::3"),
            OURS.replace("fdfe:dcba:9876::2", "198.18.0.2"),
            OURS.replace("search domain[0]", "domain"),
            OURS.replace("resolver #2", "resolver #4"),
            format!("{OURS}  nameserver[1] : 192.0.2.1\n"),
            format!("{OURS}  if_index : 3 (utun1)\n"),
            format!("{OURS}  port     : 5353\n"),
            format!("{OURS}  order    : 1\n"),
            format!("{OURS}{}", OURS.replace("#2", "#3")),
            format!(
                "{OURS}{}",
                OURS.replace("#2", "#3").replace("198.18.0.2", "192.0.2.2")
            ),
            format!("{OURS}invalid\n"),
            OURS.trim_end().into(),
        ] {
            assert!(parse(&format!("{BASE}{ORDER}{value}")).is_none());
        }
        for text in [
            "",
            "DNS configuration\n",
            "resolver #1\n",
            "DNS configuration\n\nresolver #1\n",
        ] {
            assert!(parse(text).is_none());
        }
    }
}
