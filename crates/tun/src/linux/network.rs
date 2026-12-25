use super::*;
use std::{
    ffi::CString,
    fs::OpenOptions,
    mem::zeroed,
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
};

const RESOLVE: &str = "/usr/bin/resolvectl";
const SPLITS: [(&str, &str); 4] = [
    ("-4", "0.0.0.0/1"),
    ("-4", "128.0.0.0/1"),
    ("-6", "::/1"),
    ("-6", "8000::/1"),
];

// Bound the aggregate time spent in synchronous utilities, not just one
// subprocess. Restore the previous budget before any rollback or Drop.
thread_local! {
    static DEADLINE: std::cell::Cell<Option<Instant>> = const { std::cell::Cell::new(None) };
}

pub(super) fn bounded<T>(seconds: u64, task: impl FnOnce() -> Result<T>) -> Result<T> {
    struct Restore(Option<Instant>);
    impl Drop for Restore {
        fn drop(&mut self) {
            DEADLINE.set(self.0);
        }
    }
    let _restore = Restore(DEADLINE.replace(Some(Instant::now() + Duration::from_secs(seconds))));
    task()
}

pub(super) fn tool(path: &str, args: &[&str]) -> Result<String> {
    binary(path)?;
    let mut timeout = Duration::from_secs(2);
    if let Some(deadline) = DEADLINE.get() {
        timeout = timeout.min(deadline.saturating_duration_since(Instant::now()));
        ensure!(!timeout.is_zero(), "network operation timeout");
    }
    let (code, out) = run(Command::new(path).args(args), timeout)?;
    ensure!(code == 0, "network utility failed: {path} ({code})");
    Ok(out)
}
fn ip(args: &[&str]) -> Result<String> {
    // On merged-/usr hosts one spelling is often a symlink. Never execute that alias.
    let path = ["/usr/sbin/ip", "/usr/bin/ip"]
        .into_iter()
        .find(|p| binary(p).is_ok())
        .ok_or_else(|| anyhow::anyhow!("missing trusted iproute2"))?;
    tool(path, args)
}
fn dns(args: &[&str]) -> Result<String> {
    tool(RESOLVE, args)
}

fn ifindex(dev: &str) -> Result<u32> {
    ensure!(valid_name(dev), "bad interface name");
    let name = CString::new(dev)?;
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    ensure!(index > 0, "interface disappeared");
    Ok(index)
}

fn ioctl(fd: &OwnedFd, op: libc::Ioctl, req: &mut libc::ifreq) -> Result<()> {
    if unsafe { libc::ioctl(fd.as_raw_fd(), op, req) } < 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

pub(super) fn device_name(fd: &OwnedFd) -> Result<String> {
    let mut req: libc::ifreq = unsafe { zeroed() };
    ioctl(fd, libc::TUNGETIFF, &mut req)?;
    let flags = unsafe { req.ifr_ifru.ifru_flags } as i32;
    ensure!(
        flags & (libc::IFF_TUN | libc::IFF_TAP | libc::IFF_NO_PI | libc::IFF_VNET_HDR)
            == libc::IFF_TUN | libc::IFF_NO_PI,
        "invalid TUN mode"
    );
    name(&req.ifr_name.map(|c| c as u8))
}

fn create() -> Result<OwnedFd> {
    let fd: OwnedFd = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open("/dev/net/tun")?
        .into();
    let mut req: libc::ifreq = unsafe { zeroed() };
    for (dst, src) in req.ifr_name.iter_mut().zip(b"jctun%d") {
        *dst = *src as _;
    }
    req.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI | libc::IFF_TUN_EXCL) as _;
    ioctl(&fd, libc::TUNSETIFF, &mut req)?;
    Ok(fd)
}

#[derive(PartialEq)]
struct Uplink {
    dev: String,
    index: u32,
    state: Vec<String>,
}

fn split_slot(fields: &[&str], dev: &str) -> Result<Option<usize>> {
    let Some(i) = SPLITS
        .iter()
        .position(|(_, prefix)| fields.contains(prefix))
    else {
        return Ok(None);
    };
    ensure!(
        fields.first() == Some(&SPLITS[i].1)
            && fields.windows(2).any(|p| p == ["dev", dev])
            && fields.windows(2).any(|p| p == ["proto", "static"])
            && fields.windows(2).any(|p| p == ["metric", "42761"])
            && !fields
                .iter()
                .any(|word| matches!(*word, "via" | "nexthop" | "dead" | "linkdown")),
        "unexpected split route"
    );
    Ok(Some(i))
}

fn physical(ipv6: bool, own: Option<&str>, expected: [bool; 4]) -> Result<Uplink> {
    check_addresses(&ip(&["-o", "addr", "show"])?, own, ipv6)?;
    let mut state = Vec::new();
    let mut dev = String::new();
    let mut seen = [false; 4];
    for family in ["-4", "-6"] {
        // Reject policy routing and ambiguous uplinks instead of guessing how to bypass them.
        let rules = ip(&[family, "rule", "show"])?;
        let mut main = false;
        for line in rules.lines() {
            match line.split_ascii_whitespace().collect::<Vec<_>>().as_slice() {
                ["0:", "from", "all", "lookup", "local"]
                | ["32767:", "from", "all", "lookup", "default"] => (),
                ["32766:", "from", "all", "lookup", "main"] => main = true,
                _ => anyhow::bail!("custom policy routing"),
            }
        }
        let routes = ip(&["-o", family, "route", "show", "table", "main"])?;
        if family == "-6" && !ipv6 {
            // A default can exist without any current global address. A
            // subsequent RA must not silently enable an uncaptured path.
            ensure!(
                !routes
                    .split_ascii_whitespace()
                    .any(|s| matches!(s, "default" | "::/0")),
                "IPv6 default on IPv4-only capture"
            );
        } else {
            ensure!(main, "missing main rule");
            let uplink = default_device(&routes)?;
            ensure!(dev.is_empty() || dev == uplink, "different IPv6 uplink");
            dev = uplink;
        }
        for line in routes.lines() {
            let fields: Vec<_> = line.split_ascii_whitespace().collect();
            if let Some(tun) = own
                && fields.windows(2).any(|p| p == ["dev", tun])
            {
                if let Some(i) = split_slot(&fields, tun)? {
                    ensure!(!seen[i], "duplicate split route");
                    seen[i] = true;
                } else {
                    // A new TUN can have an automatic IPv6 link-local route.
                    ensure!(
                        fields.first() == Some(&"fe80::/64"),
                        "unexpected adapter route"
                    );
                }
                continue;
            }
            ensure!(
                !fields.iter().any(|f| SPLITS.iter().any(|(_, s)| s == f)),
                "existing split route"
            );
            ensure!(
                !fields.iter().any(|s| overlaps_pool(s)),
                "TUN address conflict"
            );
            // Ignore decreasing RA lifetimes, retain gateways, devices and metrics.
            state.push(
                fields
                    .iter()
                    .enumerate()
                    .filter_map(|(i, f)| (i == 0 || fields[i - 1] != "expires").then_some(*f))
                    .collect::<Vec<_>>()
                    .join(" "),
            );
        }
    }
    ensure!(seen == expected, "missing or uncommitted split route");
    let index = ifindex(&dev)?;
    let base = format!("/sys/class/net/{dev}");
    ensure!(
        Path::new(&format!("{base}/device")).is_dir()
            && fs::read_to_string(format!("{base}/carrier"))?.trim() == "1"
            && fs::read_to_string(format!("{base}/type"))?.trim() == "1",
        "physical Ethernet/Wi-Fi required"
    );
    for line in ip(&["-o", "addr", "show", "dev", &dev, "scope", "global"])?.lines() {
        state.push(
            line.split_ascii_whitespace()
                .take(4)
                .collect::<Vec<_>>()
                .join(" "),
        );
    }
    Ok(Uplink { dev, index, state })
}

pub(super) struct Lease {
    pub fd: OwnedFd,
    pub tun: String,
    index: u32,
    mtu: u16,
    uplink: Uplink,
    ipv6: bool,
    dns_started: bool,
    committed: bool,
    down: bool,
    routes: [bool; 4],
}

impl Lease {
    pub fn uplink(&self) -> &str {
        &self.uplink.dev
    }

    pub fn prepare(ipv6: bool, mtu: u16) -> Result<Self> {
        stub::check()?;
        let uplink = physical(ipv6, None, [false; 4])?;
        ensure!(
            !dns(&["domain"])?.split_whitespace().any(|s| s == "~."),
            "existing DNS catch-all"
        );
        let fd = create()?;
        let tun = device_name(&fd)?;
        ensure!(tun.starts_with("jctun"), "unexpected TUN name");
        let index = ifindex(&tun)?;
        ip(&["link", "set", "dev", &tun, "mtu", &mtu.to_string()])?;
        ip(&[
            "-4",
            "addr",
            "add",
            "198.18.0.1/30",
            "dev",
            &tun,
            "noprefixroute",
        ])?;
        if ipv6 {
            ip(&[
                "-6",
                "addr",
                "add",
                "fdfe:dcba:9876::1/126",
                "dev",
                &tun,
                "nodad",
                "noprefixroute",
            ])?;
        }
        ip(&["link", "set", "dev", &tun, "up"])?;
        Ok(Self {
            fd,
            tun,
            index,
            mtu,
            uplink,
            ipv6,
            dns_started: false,
            committed: false,
            down: false,
            routes: [false; 4],
        })
    }

    fn owns(&self) -> Result<()> {
        ensure!(
            device_name(&self.fd)? == self.tun && ifindex(&self.tun)? == self.index,
            "lost device ownership"
        );
        Ok(())
    }

    fn verify_paths(&self) -> Result<()> {
        for (family, probe) in [
            ("-4", "1.1.1.1"),
            ("-4", "198.18.0.2"),
            ("-6", "2606:4700:4700::1111"),
            ("-6", "9000::1"),
        ]
        .into_iter()
        .take(if self.ipv6 { 4 } else { 2 })
        {
            // FIB lookups only; no packets are sent. Simulate Mihomo's SO_BINDTODEVICE.
            for bound in [false, true] {
                let mut args = vec![family, "route", "get", probe];
                if bound {
                    args.extend(["oif", self.uplink()]);
                }
                let out = ip(&args)?;
                let expected = if bound { self.uplink() } else { &self.tun };
                ensure!(
                    out.split_whitespace()
                        .collect::<Vec<_>>()
                        .windows(2)
                        .any(|p| p == ["dev", expected]),
                    "unexpected egress"
                );
            }
        }
        Ok(())
    }

    pub fn commit(&mut self) -> Result<()> {
        ensure!(!self.committed, "already committed");
        self.check()?;
        ensure!(
            !dns(&["domain"])?.split_whitespace().any(|s| s == "~."),
            "DNS conflict"
        );
        for (i, (family, prefix)) in SPLITS
            .into_iter()
            .take(if self.ipv6 { 4 } else { 2 })
            .enumerate()
        {
            self.owns()?;
            ip(&[
                family, "route", "add", prefix, "dev", &self.tun, "table", "main", "proto",
                "static", "metric", "42761",
            ])?;
            self.routes[i] = true;
        }
        self.verify_paths()?;
        self.owns()?;
        let idx = self.index.to_string();
        self.dns_started = true;
        dns(&["dns", &idx, "198.18.0.2"])?;
        dns(&["domain", &idx, "~."])?;
        self.committed = true;
        self.check()
    }

    pub fn check(&self) -> Result<()> {
        self.owns()?;
        let base = format!("/sys/class/net/{}", self.tun);
        let flags = fs::read_to_string(format!("{base}/flags"))?;
        ensure!(
            u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16)? & libc::IFF_UP as u32
                != 0
                && fs::read_to_string(format!("{base}/mtu"))?
                    .trim()
                    .parse::<u16>()?
                    == self.mtu,
            "adapter changed"
        );
        stub::check()?;
        ensure!(
            physical(self.ipv6, Some(&self.tun), self.routes)? == self.uplink,
            "uplink changed"
        );
        if self.committed {
            self.verify_paths()?;
            let idx = self.index.to_string();
            ensure!(
                dns(&["dns", &idx])?.split_once(": ").map(|(_, v)| v.trim()) == Some("198.18.0.2")
                    && dns(&["domain", &idx])?
                        .split_once(": ")
                        .map(|(_, v)| v.trim())
                        == Some("~.")
                    && dns(&["domain"])?
                        .split_whitespace()
                        .filter(|d| *d == "~.")
                        .count()
                        == 1,
                "lost resolved settings"
            );
        }
        Ok(())
    }

    pub fn stop(&mut self) -> Result<()> {
        if self.down {
            return Ok(());
        }
        self.owns()?;
        let idx = self.index.to_string();
        let dns_ok = !self.dns_started
            || (dns(&["revert", &idx]).is_ok()
                && ["dns", "domain"].iter().all(|kind| {
                    dns(&[kind, &idx]).is_ok_and(|value| {
                        value
                            .split_once(':')
                            .is_some_and(|(_, rest)| rest.trim().is_empty())
                    })
                }));
        self.dns_started = !dns_ok;
        for (i, (family, prefix)) in SPLITS.into_iter().enumerate().rev() {
            if self.routes[i] {
                self.owns()?;
                let _ = ip(&[
                    family, "route", "del", prefix, "dev", &self.tun, "table", "main", "proto",
                    "static", "metric", "42761",
                ]);
            }
        }
        // An absent route (including one already removed by the OS) is clean.
        // Do not delete a replacement owned by another link or another metric.
        for family in ["-4", "-6"] {
            if !SPLITS
                .iter()
                .enumerate()
                .any(|(i, (f, _))| *f == family && self.routes[i])
            {
                continue;
            }
            self.owns()?;
            if let Ok(routes) = ip(&[
                "-o", family, "route", "show", "table", "main", "dev", &self.tun,
            ]) {
                for (i, (f, prefix)) in SPLITS.into_iter().enumerate() {
                    if f == family && !routes.split_ascii_whitespace().any(|word| word == prefix) {
                        self.routes[i] = false;
                    }
                }
            }
        }
        self.owns()?;
        // A link-down route can remain usable on Linux. Delete each confirmed
        // addition above; also bring the dedicated link down while the core exits.
        ip(&["link", "set", "dev", &self.tun, "down"])?;
        self.down = dns_ok && !self.routes.contains(&true);
        ensure!(self.down, "incomplete network cleanup");
        Ok(())
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if bounded(10, || self.stop()).is_err() {
            eprintln!("jetclash-tund: incomplete TUN cleanup");
        }
    }
}

#[test]
fn split_routes_require_the_same_device_metric_and_protocol() -> Result<()> {
    let check =
        |line: &str| split_slot(&line.split_ascii_whitespace().collect::<Vec<_>>(), "jctun0");
    let route = "0.0.0.0/1 dev jctun0 proto static scope link metric 42761";
    assert_eq!(check(route)?, Some(0));
    assert_eq!(
        check("::/1 dev jctun0 proto static metric 42761 pref medium")?,
        Some(2)
    );
    assert_eq!(check("fe80::/64 dev jctun0")?, None);
    for broken in [
        route.replace("static", "boot"),
        route.replace("42761", "1"),
        route.replace("jctun0", "eth0"),
        format!("{route} linkdown"),
        format!("{route} via 1.2.3.4"),
    ] {
        assert!(check(&broken).is_err());
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn failed_check_does_not_limit_cleanup() {
    assert!(DEADLINE.get().is_none());
    let result: Result<()> = bounded(5, || {
        assert!(DEADLINE.get().is_some());
        anyhow::bail!("simulated failure")
    });
    assert!(result.is_err());
    assert!(DEADLINE.get().is_none());
}
