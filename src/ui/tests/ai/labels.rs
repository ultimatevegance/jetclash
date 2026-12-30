use super::*;
use checks::{Failure, ProxyEnv};

pub(super) fn name(target: Target) -> &'static str {
    match target {
        Target::Reputation => t("IP health score"),
        Target::DualStack => "IPv4 / IPv6",
        Target::Region(_) => t("Exit region"),
        Target::Web(_) => t("Web & TLS"),
        Target::Login(_) => t("Sign-in service"),
        Target::Api(_) => "API",
        Target::Dns(_) => "DNS",
        Target::Cli(s) => s.cli(),
        Target::ProxyEnv => t("Proxy variables"),
    }
}

pub(super) fn title(target: Target) -> String {
    match target.service() {
        Some(s) if !matches!(target, Target::Cli(_)) => format!("{} · {}", s.name(), name(target)),
        _ => name(target).into(),
    }
}

pub(super) fn tone(level: Level, p: Palette) -> Rgba {
    match level {
        Level::Pass => p.green,
        Level::Info => p.dim,
        Level::Warning => p.amber,
        Level::Failed => p.red,
    }
}

pub(super) fn flag_text(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => t("Detected"),
        Some(false) => t("No match"),
        None => t("Unknown"),
    }
}

pub(super) fn flags(profile: &Profile) -> [(&'static str, Option<bool>); 5] {
    [
        (t("Hosting"), profile.datacenter),
        ("VPN", profile.vpn),
        (t("Proxy network"), profile.proxy),
        ("Tor", profile.tor),
        (t("Mobile network"), profile.mobile),
    ]
}

pub(super) fn place(profile: &Profile) -> String {
    let country = profile
        .country
        .as_deref()
        .map(|code| country_label(code, code));
    [country.as_deref(), profile.city.as_deref()]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" · ")
}

pub(super) fn owner(profile: &Profile) -> String {
    let asn = profile.asn.map(|n| format!("AS{n}"));
    [asn.as_deref(), profile.org.as_deref()]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" · ")
}

pub(super) fn family_verdict(v4: &Option<String>, v6: &Option<String>) -> &'static str {
    match (v4, v6) {
        (Some(a), Some(b)) if a == b => t("Same region"),
        (Some(_), Some(_)) => t("Different regions"),
        _ => t("Unknown"),
    }
}

pub(super) fn families(v4: &Option<String>, v6: &Option<String>) -> String {
    format!(
        "IPv4 {} · IPv6 {}",
        v4.as_deref().unwrap_or("—"),
        v6.as_deref().unwrap_or("—")
    )
}

// Only the presentation inverts IPQuery's scale. Keep the provider's original
// value in diagnostics so reloading a saved result never inverts it twice.
pub(super) fn health_score(profile: &Profile) -> Option<u8> {
    100u8.checked_sub(profile.risk?)
}

pub(super) fn health_color(score: Option<u8>, p: Palette) -> Rgba {
    // A continuous scale, without inventing pass/fail cutoffs for the provider.
    match score {
        None => p.muted,
        Some(n @ 0..=50) => blend(p.red, p.amber, f32::from(n) / 50.),
        Some(n) => blend(p.amber, p.green, f32::from(n - 50) / 50.),
    }
}

pub(super) fn health_note() -> &'static str {
    t(
        "JetClash subtracts the IPQuery risk score from 100. Higher scores mean lower network risk. The score cannot predict account restrictions.",
    )
}

pub(super) fn points(value: Option<u8>) -> String {
    value.map_or_else(|| "—".into(), |n| ltr_token(format!("{n}/100")))
}

pub(super) fn concise(row: &Finding) -> String {
    match &row.result {
        O::Reputation(p) => format!("{} · {}", name(row.target), points(health_score(p))),
        O::DualStack { v4, v6 } => format!("{} · {}", family_verdict(v4, v6), families(v4, v6)),
        O::Region { country, .. } => {
            let status = match row.level() {
                Level::Pass => t("Region OK"),
                Level::Warning => t("Not listed"),
                _ => t("Unknown"),
            };
            format!("{country} · {status}")
        }
        O::Http { code, ms } => {
            let delay = ltr_token(format!("{ms} ms"));
            let verdict = match code {
                401 if matches!(row.target, Target::Api(_)) => {
                    return format!("{} · 401 · {delay}", t("Reachable"));
                }
                200..=299 => t("Reachable"),
                301 | 302 | 303 | 307 | 308 => t("Redirect"),
                _ => return format!("HTTP {code} · {delay}"),
            };
            format!("{verdict} · {delay}")
        }
        O::Dns { v4: true, v6: true } => "IPv4 + IPv6".into(),
        O::Dns { v4: true, .. } => "IPv4".into(),
        O::Dns { .. } => "IPv6".into(),
        O::ProxyDns => t("Handled by proxy").into(),
        O::Cli(true) => t("Detected").into(),
        O::Cli(false) => t("Not found").into(),
        O::ProxyEnv(state) => match state {
            ProxyEnv::LocalMatch => t("Matches Mihomo"),
            ProxyEnv::Invalid => t("Invalid proxy URL"),
            ProxyEnv::Bypass => "NO_PROXY=*",
            ProxyEnv::Absent => t("Not inherited"),
            ProxyEnv::Configured => t("Detected"),
        }
        .into(),
        O::Failed(reason) => match reason {
            Failure::Timeout => t("Request timed out").into(),
            Failure::Connection => t("Connection or TLS failed").into(),
            Failure::Response => t("Unrecognized response").into(),
            Failure::Status(code) => format!("HTTP {code}"),
            Failure::Dns => t("DNS lookup failed").into(),
        },
    }
}

pub(super) fn source(target: Target) -> &'static str {
    match target {
        Target::DualStack => "ipv4.geojs.io · ipv6.geojs.io",
        Target::ProxyEnv => "HTTPS_PROXY · HTTP_PROXY · NO_PROXY",
        _ => target.host(),
    }
}

pub(super) fn profile_detail(p: &Profile, hide: bool) -> String {
    let address = if hide {
        t("Public IP hidden").to_owned()
    } else {
        [p.ip.to_string(), place(p), owner(p)]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("\n")
    };
    let signals = flags(p)
        .map(|(label, value)| format!("{label} · {}", flag_text(value)))
        .join("\n");
    let raw = points(p.risk);
    let label = t("IP risk score");
    let note = health_note();
    format!("IPQuery · {label} · {raw}\n\n{address}\n\n{signals}\n\n{note}")
}

fn http_detail(target: Target, code: u16) -> String {
    let hint = match code {
        401 if matches!(target, Target::Api(_)) => {
            t("The API responded without credentials. Sign-in and model access were not tested.")
        }
        403 | 451 => {
            t("Request refused. Check the service status, region policy and browser verification.")
        }
        429 => t("Rate limited. Wait before testing again."),
        500.. => t("Server error. Check the service status and try again later."),
        _ => t("TLS verified. Only response headers were checked. Redirects were not followed."),
    };
    // The short label already shows the HTTP code on errors.
    if matches!(code, 200..=299 | 301 | 302 | 303 | 307 | 308)
        || (code == 401 && matches!(target, Target::Api(_)))
    {
        format!("HTTP {code}\n{hint}")
    } else {
        hint.to_owned()
    }
}

pub(super) fn explain(row: &Finding) -> String {
    let hint = match &row.result {
        O::Reputation(p) => return profile_detail(p, false),
        O::DualStack {
            v4: Some(a),
            v6: Some(b),
        } if a != b => t(
            "The two GeoJS requests saw different regions. Check the IPv6 route and DNS settings.",
        ),
        O::DualStack {
            v4: Some(_),
            v6: Some(_),
        } => t("Both requests saw the same region."),
        O::DualStack { .. } => {
            t("Only one address family responded. The regions cannot be compared.")
        }
        O::Region { ip, .. } => {
            let edge = ip.map(|i| format!("{i}\n")).unwrap_or_default();
            let policy = match row.target {
                Target::Region(Service::Claude) => {
                    "https://www.anthropic.com/legal/supported-regions"
                }
                _ => "https://help.openai.com/en/articles/7947663",
            };
            let note = t("Region reported by the service. Listing alone does not confirm access.");
            return format!("{edge}{note}\n{policy}");
        }
        O::Http { code, .. } => return http_detail(row.target, *code),
        O::Dns { .. } => t("Resolved through the system DNS resolver."),
        O::ProxyDns => t("The proxy resolves this host. No local DNS lookup was sent."),
        O::Cli(_) => t(
            "Checked PATH and common install locations without running the command. Terminal settings can differ.",
        ),
        O::ProxyEnv(_) => t(
            "Only proxy variables inherited by JetClash were checked. Verify your terminal separately.",
        ),
        O::Failed(Failure::Status(429)) => t("Rate limited. Wait before testing again."),
        O::Failed(Failure::Status(_) | Failure::Response) => {
            t("The provider returned no usable result. Try again later.")
        }
        O::Failed(_) => t("Check the selected route, DNS and trusted certificates, then retry."),
    };
    hint.to_owned()
}
