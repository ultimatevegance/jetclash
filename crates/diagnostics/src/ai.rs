//! On-demand checks of a fixed set of public HTTPS endpoints and local signals.
//! No shell commands, account files, API keys, cookies or custom service URLs.
use crate::{RequestKind, Route, client, run};
use anyhow::{Result, ensure};
use futures_util::{StreamExt, stream};
use serde::{Deserialize, Serialize};
use std::{net::IpAddr, time::Duration};

mod local;
mod network;
mod regions;
#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
pub enum Service {
    Claude,
    ChatGpt,
}

impl Service {
    pub const ALL: [Self; 2] = [Self::Claude, Self::ChatGpt];

    pub fn name(self) -> &'static str {
        match self {
            Self::Claude => "Claude",
            Self::ChatGpt => "ChatGPT",
        }
    }

    pub fn cli(self) -> &'static str {
        match self {
            Self::Claude => "Claude Code",
            Self::ChatGpt => "Codex",
        }
    }

    pub fn host(self) -> &'static str {
        match self {
            Self::Claude => "claude.ai",
            Self::ChatGpt => "chatgpt.com",
        }
    }

    pub fn targets(self) -> [Target; 6] {
        use Target::*;
        [
            Region(self),
            Web(self),
            Login(self),
            Api(self),
            Dns(self),
            Cli(self),
        ]
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
pub enum Target {
    Reputation,
    DualStack,
    Region(Service),
    Web(Service),
    Login(Service),
    Api(Service),
    Dns(Service),
    Cli(Service),
    ProxyEnv,
}

impl Target {
    pub fn all() -> impl Iterator<Item = Target> {
        [Self::Reputation, Self::DualStack]
            .into_iter()
            .chain(Service::ALL.into_iter().flat_map(Service::targets))
            .chain([Self::ProxyEnv])
    }

    pub fn service(self) -> Option<Service> {
        match self {
            Self::Region(s)
            | Self::Web(s)
            | Self::Login(s)
            | Self::Api(s)
            | Self::Dns(s)
            | Self::Cli(s) => Some(s),
            Self::Reputation | Self::DualStack | Self::ProxyEnv => None,
        }
    }

    // These stable keys are also used by the result store and the UI driver.
    pub fn id(self) -> &'static str {
        use Service::*;
        match self {
            Self::Reputation => "reputation",
            Self::DualStack => "dual-stack",
            Self::ProxyEnv => "proxy-env",
            Self::Region(Claude) => "claude-region",
            Self::Region(ChatGpt) => "chatgpt-region",
            Self::Web(Claude) => "claude-web",
            Self::Web(ChatGpt) => "chatgpt-web",
            Self::Login(Claude) => "claude-login",
            Self::Login(ChatGpt) => "chatgpt-login",
            Self::Api(Claude) => "claude-api",
            Self::Api(ChatGpt) => "chatgpt-api",
            Self::Dns(Claude) => "claude-dns",
            Self::Dns(ChatGpt) => "chatgpt-dns",
            Self::Cli(Claude) => "claude-cli",
            Self::Cli(ChatGpt) => "chatgpt-cli",
        }
    }

    pub fn host(self) -> &'static str {
        use Service::*;
        match self {
            Self::Reputation => "api.ipquery.io",
            Self::DualStack => "GeoJS",
            Self::Web(s) | Self::Region(s) | Self::Dns(s) => s.host(),
            Self::Login(Claude) => "platform.claude.com",
            Self::Login(ChatGpt) => "auth.openai.com",
            Self::Api(Claude) => "api.anthropic.com",
            Self::Api(ChatGpt) => "api.openai.com",
            Self::Cli(Claude) => "claude",
            Self::Cli(ChatGpt) => "codex",
            Self::ProxyEnv => "HTTPS_PROXY / HTTP_PROXY",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Request {
    All,
    Service(Service),
    One(Target),
}

impl Request {
    pub fn contains(self, target: Target) -> bool {
        match self {
            Self::All => true,
            Self::Service(s) => target.service() == Some(s),
            Self::One(t) => target == t,
        }
    }

    pub fn targets(self) -> impl Iterator<Item = Target> {
        Target::all().filter(move |&t| self.contains(t))
    }

    pub fn overlaps(self, other: Self) -> bool {
        self.targets().any(|target| other.contains(target))
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Profile {
    pub ip: IpAddr,
    pub country: Option<String>,
    pub city: Option<String>,
    pub org: Option<String>,
    pub asn: Option<u32>,
    pub risk: Option<u8>,
    pub datacenter: Option<bool>,
    pub proxy: Option<bool>,
    pub vpn: Option<bool>,
    pub tor: Option<bool>,
    pub mobile: Option<bool>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ProxyEnv {
    Absent,
    Configured,
    LocalMatch,
    Invalid,
    Bypass,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Failure {
    Timeout,
    Connection,
    Response,
    Status(u16),
    Dns,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Observation {
    Reputation(Profile),
    DualStack {
        v4: Option<String>,
        v6: Option<String>,
    },
    Region {
        country: String,
        ip: Option<IpAddr>,
    },
    Http {
        code: u16,
        ms: u64,
    },
    Dns {
        v4: bool,
        v6: bool,
    },
    ProxyDns,
    Cli(bool),
    ProxyEnv(ProxyEnv),
    Failed(Failure),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub target: Target,
    pub result: Observation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Level {
    Pass,
    Info,
    Warning,
    Failed,
}

impl Finding {
    pub fn sensitive(&self) -> bool {
        matches!(
            self.result,
            Observation::Reputation(_) | Observation::DualStack { .. } | Observation::Region { .. }
        )
    }

    pub fn level(&self) -> Level {
        use Observation::*;
        match &self.result {
            // IPQuery reports an observation, not a universal pass threshold.
            Reputation(_) => Level::Info,
            DualStack {
                v4: Some(a),
                v6: Some(b),
            } => {
                if a == b {
                    Level::Pass
                } else {
                    Level::Warning
                }
            }
            DualStack { .. } | ProxyDns | Cli(false) => Level::Info,
            Region { country, .. } => match self
                .target
                .service()
                .and_then(|s| regions::listed(s, country))
            {
                Some(true) => Level::Pass,
                Some(false) => Level::Warning,
                None => Level::Info,
            },
            Http {
                code: 200..=299, ..
            } => Level::Pass,
            // The models endpoint is expected to reject an anonymous request.
            Http { code: 401, .. } if matches!(self.target, Target::Api(_)) => Level::Pass,
            Http {
                code: 301 | 302 | 303 | 307 | 308,
                ..
            } if !matches!(self.target, Target::Api(_)) => Level::Pass,
            Http { code: 500.., .. } | Failed(_) => Level::Failed,
            Http { .. } => Level::Warning,
            Dns { .. } | Cli(true) => Level::Pass,
            ProxyEnv(crate::ai::ProxyEnv::Invalid | crate::ai::ProxyEnv::Bypass) => Level::Warning,
            ProxyEnv(crate::ai::ProxyEnv::LocalMatch) => Level::Pass,
            ProxyEnv(_) => Level::Info,
        }
    }

    // A saved observation is data, never input to a request.
    pub fn valid(&self) -> bool {
        use Observation::*;
        let code = |c: &str| regions::country(c).as_deref() == Some(c);
        match (&self.target, &self.result) {
            (_, Failed(Failure::Status(c))) => (100..600).contains(c),
            (_, Failed(_)) => true,
            (Target::Reputation, Reputation(p)) => {
                p.risk.is_none_or(|v| v <= 100)
                    && p.country.as_deref().is_none_or(code)
                    && [&p.city, &p.org]
                        .into_iter()
                        .flatten()
                        .all(|s| network::safe_text(s))
            }
            (Target::DualStack, DualStack { v4, v6 }) => {
                (v4.is_some() || v6.is_some())
                    && v4.as_deref().is_none_or(code)
                    && v6.as_deref().is_none_or(code)
            }
            (Target::Region(_), Region { country, .. }) => code(country),
            (Target::Web(_) | Target::Login(_) | Target::Api(_), Http { code, ms }) => {
                (100..600).contains(code) && *ms <= 120_000
            }
            (Target::Dns(_), Dns { v4, v6 }) => *v4 || *v6,
            (Target::Dns(_), ProxyDns)
            | (Target::Cli(_), Cli(_))
            | (Target::ProxyEnv, ProxyEnv(_)) => true,
            _ => false,
        }
    }
}

pub fn check(
    route: Route<'_>,
    request: Request,
    timeout: Duration,
    cancelled: impl Fn() -> bool,
) -> Result<Vec<Finding>> {
    let timeout = timeout.clamp(Duration::from_secs(2), Duration::from_secs(12));
    run(async {
        let http = client(route, timeout, RequestKind::Ai)?;
        let check = |target| {
            let http = &http;
            let cancelled = &cancelled;
            async move {
                ensure!(!cancelled(), "Request cancelled");
                let probe = network::observe(http, route, target);
                let result = tokio::time::timeout(timeout + Duration::from_millis(300), probe)
                    .await
                    .unwrap_or(Err(Failure::Timeout))
                    .unwrap_or_else(Observation::Failed);
                Ok(Finding { target, result })
            }
        };
        use futures_util::TryStreamExt;
        let work = stream::iter(request.targets().map(check))
            .buffered(6)
            .try_collect::<Vec<_>>();
        // Drop in-flight futures as soon as the worker retires this route.
        futures_util::pin_mut!(work);
        loop {
            if let Ok(result) = tokio::time::timeout(Duration::from_millis(100), &mut work).await {
                ensure!(!cancelled(), "Request cancelled");
                return result;
            }
            ensure!(!cancelled(), "Request cancelled");
        }
    })
}
