//! The controller reports intent. Independently compare the OS route table
//! with the ranges installed by the pinned core, including exclusions.
use super::platform;
use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use jetclash_tun::hosted::Policy;
use std::{
    collections::BTreeSet,
    time::{Duration, Instant},
};

const NETWORK: &str = "Network state unconfirmed";

fn subtract(net: IpNet, exclude: IpNet, output: &mut Vec<IpNet>) -> Result<()> {
    if exclude.contains(&net) {
        return Ok(());
    }
    if net.contains(&exclude) {
        for half in net.subnets(net.prefix_len() + 1)? {
            subtract(half, exclude, output)?;
        }
    } else {
        ensure!(output.len() < 4096, NETWORK);
        output.push(net);
    }
    Ok(())
}

fn routes(darwin: bool, ipv6: bool, exclusions: &[String]) -> Result<BTreeSet<IpNet>> {
    let mut nets = vec!["0.0.0.0/0".parse()?];
    if ipv6 {
        nets.push("::/0".parse()?);
    }
    // Darwin's native implementation splits each default into eight ranges
    // starting at 1/8. Neither family includes its all-zero /8.
    let mut cuts = Vec::new();
    if darwin {
        cuts.extend(["0.0.0.0/8", "::/8"]);
    }
    cuts.extend(exclusions.iter().map(String::as_str));
    for cut in cuts {
        let exclude = cut.parse()?;
        let mut next = Vec::new();
        for net in nets {
            subtract(net, exclude, &mut next)?;
        }
        nets = next;
    }
    ensure!(
        nets.iter().any(|n| n.addr().is_ipv4())
            && (!ipv6 || nets.iter().any(|n| n.addr().is_ipv6())),
        NETWORK
    );
    Ok(nets.into_iter().collect())
}

#[derive(Clone)]
pub(super) struct Audit {
    pub expected: BTreeSet<IpNet>,
    pub policy: Policy,
    pub index: Option<u64>,
}

pub(super) fn settle(budget: Duration, mut check: impl FnMut() -> bool) -> bool {
    try_settle(budget, || Ok(check())).unwrap_or(false)
}

pub(super) fn try_settle(
    budget: Duration,
    mut check: impl FnMut() -> Result<bool>,
) -> Result<bool> {
    let end = Instant::now() + budget;
    let mut delay = Duration::from_millis(25);
    loop {
        if check()? {
            return Ok(true);
        }
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(false);
        }
        std::thread::sleep(left.min(delay));
        delay = (delay * 2).min(Duration::from_millis(300));
    }
}

impl Audit {
    pub fn new(policy: Policy) -> Result<Self> {
        let expected = if policy.adapter.auto_route {
            routes(
                cfg!(target_os = "macos"),
                policy.ipv6,
                &policy.adapter.route_exclude_address,
            )?
        } else {
            BTreeSet::new()
        };
        Ok(Self {
            expected,
            policy,
            index: None,
        })
    }

    pub fn before(&self) -> Result<()> {
        ensure!(self.index.is_none() && platform::absent(self), NETWORK);
        Ok(())
    }

    pub fn confirm(&mut self, pid: u32) -> Result<()> {
        ensure!(
            settle(Duration::from_secs(2), || {
                self.index = platform::active(self, pid);
                self.index.is_some()
            }),
            NETWORK
        );
        Ok(())
    }

    pub fn verify(&self, pid: u32) -> Result<()> {
        let index = self.index.context(NETWORK)?;
        ensure!(platform::active(self, pid) == Some(index), NETWORK);
        Ok(())
    }

    pub fn removed(&self) -> bool {
        settle(Duration::from_secs(3), || platform::absent(self))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn platform_routes_and_nested_exclusions_are_exact() -> Result<()> {
        let addresses = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
        let darwin = routes(true, true, &[])?;
        assert_eq!(darwin.len(), 16);
        for s in ["0.0.0.1", "::1"] {
            assert!(!darwin.iter().any(|n| n.contains(&addresses(s))));
        }
        assert_eq!(routes(false, false, &[])?.len(), 1);
        assert_eq!(routes(false, true, &[])?.len(), 2);
        for darwin in [false, true] {
            let excluded = [
                "10.0.0.0/8".into(),
                "10.0.1.0/24".into(),
                "::1/128".into(),
                "2001:db8::/32".into(),
            ];
            let table = routes(darwin, true, &excluded)?;
            for s in ["10.0.0.1", "10.0.1.1", "::1", "2001:db8::1"] {
                assert!(!table.iter().any(|n| n.contains(&addresses(s))));
            }
            for s in ["9.255.255.255", "11.0.0.0", "2001:db7::1", "2001:db9::1"] {
                assert_eq!(
                    table.iter().filter(|n| n.contains(&addresses(s))).count(),
                    1
                );
            }
        }
        assert!(routes(false, true, &["0.0.0.0/1".into(), "128.0.0.0/1".into()]).is_err());
        Ok(())
    }
}
