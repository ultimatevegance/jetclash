use crate::data::{MAX_PROFILE, Profile, Source, now, read_limited, web_url};
use crate::system_proxy::{ProxyStatus, SystemProxy};
use anyhow::{Context, Result, anyhow, ensure};
use jetclash_subscription::{Downloaded, Options, Proxy, fetch_cancellable, normalize, parse_link};
use std::{path::PathBuf, sync::Arc};

#[derive(Clone)]
pub enum Input {
    File(PathBuf),
    Text(String),
}

#[derive(Clone)]
pub struct Import {
    pub input: Input,
    pub name: String,
    pub activate: bool,
    pub user_agent: String,
    pub timeout_secs: u64,
    pub use_proxy: bool,
    pub system_proxy: bool,
    pub trusted_redirect_hosts: Vec<String>,
    /// One explicitly requested download through the displayed listener. The
    /// saved subscription retains its original routing choice.
    pub retry_via: Option<u16>,
    /// `None` follows the server's `profile-update-interval`; zero disables.
    pub interval: Option<u64>,
}

impl Import {
    pub fn new(input: Input) -> Self {
        let defaults = Options::default();
        Self {
            input,
            name: String::new(),
            activate: true,
            user_agent: String::new(),
            timeout_secs: defaults.timeout_secs,
            use_proxy: false,
            system_proxy: false,
            trusted_redirect_hosts: Vec::new(),
            retry_via: None,
            interval: None,
        }
    }
    pub fn run(self, port: Option<u16>) -> Result<Profile> {
        self.run_cancellable(port, &|| false)
    }
    pub(crate) fn run_cancellable(
        self,
        port: Option<u16>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Profile> {
        ensure!(!cancelled(), "Import cancelled");
        let mut name = self.name.trim().to_owned();
        let text = match self.input {
            Input::File(path) => {
                if name.is_empty() {
                    name = path
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or_default()
                        .to_owned();
                }
                let input = String::from_utf8(read_limited(&path, MAX_PROFILE)?)
                    .context(msgid!("Expected a UTF-8 profile"))?;
                return local(name, &input);
            }
            Input::Text(text) => text,
        };
        let link = text.trim();
        let Some((scheme, _)) = link.split_once("://") else {
            return local(name, &text);
        };
        let scheme_lower = scheme.to_ascii_lowercase();
        if link.contains(['\r', '\n'])
            || !matches!(
                scheme_lower.as_str(),
                "jetclash"
                    | "clash"
                    | "clash-verge"
                    | "clashmeta"
                    | "mihomo"
                    | "flclash"
                    | "sub"
                    | "https"
                    | "http"
            )
        {
            return local(name, &text);
        }
        // A proxy URI with userinfo is a node, never a subscription request.
        if matches!(scheme_lower.as_str(), "http" | "https") && web_url(link).is_err() {
            return local(name, &text);
        }
        let (url, hint) = parse_link(link)?;
        let mut source = Source {
            url,
            user_agent: self.user_agent,
            timeout_secs: self.timeout_secs,
            interval: self.interval.unwrap_or_default(),
            use_proxy: self.use_proxy,
            system_proxy: self.system_proxy,
            trusted_redirect_hosts: self.trusted_redirect_hosts,
            ..Default::default()
        };
        let data = if let Some(expected) = self.retry_via {
            ensure!(
                !source.use_proxy && !source.system_proxy && expected > 0 && Some(expected) == port,
                msgid!("Test route changed")
            );
            let once = Source {
                use_proxy: true,
                ..source.clone()
            };
            download_cancellable(&once, port, cancelled)?
        } else {
            download_cancellable(&source, port, cancelled)?
        };
        if name.is_empty() {
            name = hint
                .or(data.name)
                .unwrap_or_else(|| "Subscription".to_owned());
        }
        if self.interval.is_none() {
            source.interval = data.interval_minutes.unwrap_or(0).min(525600);
        }
        source.usage = data.usage;
        source.web_page = data.web_page;
        let mut profile = Profile::local(name, data.yaml);
        source.refreshed = Some(profile.updated);
        profile.source = Some(source);
        profile.validate()?;
        Ok(profile)
    }
}

pub fn local(name: String, text: &str) -> Result<Profile> {
    ensure!(text.len() as u64 <= MAX_PROFILE, "Profile exceeds 16 MiB");
    let yaml = normalize(text).or_else(|error| {
        // A direct-only local rules file need not contain a proxy list.
        let Ok(value) = super::config::parse(text) else {
            return Err(error);
        };
        if value.get("proxies").is_none()
            && value.get("proxy-providers").is_none()
            && value["rules"].is_array()
        {
            Ok(text.to_string())
        } else {
            Err(error)
        }
    })?;
    let name = if name.is_empty() {
        "Local".to_owned()
    } else {
        name
    };
    let profile = Profile::local(name, yaml);
    profile.validate()?;
    Ok(profile)
}
fn system_route(status: ProxyStatus) -> Result<Proxy> {
    ensure!(
        status.manual && !status.pac && !status.auto_discovery,
        msgid!("A manual system proxy is required")
    );
    // ProxyStatus supplies validated host:port strings, or just the protocol
    // for redacted endpoints. Reject missing and ambiguous routes per scheme.
    let endpoint = |scheme: &str| {
        let mut matching = status.endpoints.iter().filter_map(|entry| {
            let (kind, address) = entry.split_once(' ').unwrap_or((entry, ""));
            (kind == scheme || kind == "HTTP/HTTPS").then_some(address)
        });
        let address = matching.next()?;
        (!address.is_empty() && matching.next().is_none()).then(|| address.to_owned())
    };
    Ok(Proxy::System {
        http: endpoint("HTTP"),
        https: endpoint("HTTPS"),
    })
}

pub fn download(source: &Source, port: Option<u16>) -> Result<Downloaded> {
    download_cancellable(source, port, &|| false)
}

pub(crate) fn download_cancellable(
    source: &Source,
    port: Option<u16>,
    cancelled: &dyn Fn() -> bool,
) -> Result<Downloaded> {
    ensure!(!cancelled(), "Subscription cancelled");
    source.validate()?;
    let options = Options {
        user_agent: {
            let ua = source.user_agent.trim();
            if ua.is_empty() || matches!(ua, "JetClash/1.0.0" | "JetClash/1.0.1" | "clash.meta") {
                Options::default().user_agent
            } else {
                ua.to_owned()
            }
        },
        timeout_secs: source.timeout_secs,
        trusted_redirect_hosts: source.trusted_redirect_hosts.clone(),
        proxy: if source.use_proxy {
            Proxy::Mihomo(port.context(msgid!("Start Mihomo before updating"))?)
        } else if source.system_proxy {
            system_route(
                SystemProxy::inspect()
                    .map_err(|_| anyhow!(msgid!("Cannot inspect system proxy")))?,
            )?
        } else {
            Proxy::Direct
        },
    };
    fetch_cancellable(&source.url, &options, cancelled)
}

pub fn refresh(profile: &mut Profile, previous: &Profile, data: Downloaded) -> Result<()> {
    ensure!(
        profile.source == previous.source && Arc::ptr_eq(&profile.yaml, &previous.yaml),
        msgid!("Subscription changed during refresh")
    );
    let src = profile.source.as_mut().context("Missing remote source")?;
    // A missing header is unknown, not an up-to-date reading from a previous response.
    src.usage = data.usage;
    src.web_page = data.web_page;
    if profile.yaml.as_ref() != data.yaml {
        profile.yaml = data.yaml.into();
    }
    profile.updated = now();
    src.refreshed = Some(profile.updated);
    profile.validate()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn import_retry_requires_the_displayed_live_port_and_direct_source() -> Result<()> {
        use std::net::{Ipv4Addr, TcpListener};

        let feed = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let mixed = listener.local_addr()?.port();
        let stale = feed.local_addr()?.port();
        for (expected, live, use_proxy) in [
            (mixed, None, false),
            (stale, Some(mixed), false),
            (0, Some(0), false),
            (mixed, Some(mixed), true),
        ] {
            let mut request =
                Import::new(Input::Text(format!("http://{}/feed", feed.local_addr()?)));
            request.timeout_secs = 1;
            request.use_proxy = use_proxy;
            request.retry_via = Some(expected);
            let error = request.run(live).err().context("invalid retry accepted")?;
            assert!(error.to_string().contains("Test route changed"), "{error}");
            assert!(!error.is::<jetclash_subscription::TransferError>());
        }
        for socket in [feed, listener] {
            socket.set_nonblocking(true)?;
            assert_eq!(
                socket.accept().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
        }
        Ok(())
    }

    #[test]
    fn required_proxy_cannot_fall_back() {
        let source = Source {
            url: "http://127.0.0.1:1/secret".into(),
            timeout_secs: 1,
            use_proxy: true,
            ..Default::default()
        };
        let error = download(&source, None).err().unwrap();
        assert!(error.to_string().contains("Start Mihomo"));
        assert!(!format!("{error:?}").contains("secret"));
        assert!(system_route(ProxyStatus::default()).is_err());
        let mut status = ProxyStatus {
            manual: true,
            endpoints: vec!["HTTP/HTTPS 127.0.0.1:7890".into()],
            ..Default::default()
        };
        assert!(matches!(system_route(status.clone()).unwrap(),
            Proxy::System { http: Some(a), https: Some(b) } if a == b && a == "127.0.0.1:7890"));
        status.endpoints.push("HTTP".into());
        assert!(matches!(
            system_route(status.clone()).unwrap(),
            Proxy::System {
                http: None,
                https: Some(_)
            }
        ));
        status.pac = true;
        assert!(system_route(status).is_err());
    }

    #[test]
    fn local_rules_and_bare_nodes_are_both_importable() {
        let rules = "rules: ['MATCH,DIRECT']";
        assert_eq!(&*local("Rules".into(), rules).unwrap().yaml, rules);
        let node = "- {name: Test, type: socks5, server: localhost, port: 1080}";
        let p = Import::new(Input::Text(node.into())).run(None).unwrap();
        assert!(p.yaml.contains("proxy-groups"));
        assert!(p.source.is_none());
    }
    #[test]
    fn manual_refresh_updates_website_without_resuming_migrated_schedule() -> Result<()> {
        let mut profile = Profile::local("Test", "proxies: []");
        profile.source = Some(Source {
            url: "https://example.invalid/sub".into(),
            timeout_secs: 10,
            web_page: Some("https://example.invalid/old".into()),
            paused_interval: Some(30),
            ..Default::default()
        });
        let previous = profile.clone();
        let data = Downloaded {
            yaml: profile.yaml.to_string(),
            name: None,
            interval_minutes: Some(60),
            web_page: Some("https://example.invalid/new".into()),
            usage: None,
        };
        refresh(&mut profile, &previous, data)?;
        assert_eq!(profile.next_refresh(), None);
        let source = profile.source.unwrap();
        assert_eq!(source.paused_interval, Some(30));
        assert_eq!(
            source.web_page.as_deref(),
            Some("https://example.invalid/new")
        );
        Ok(())
    }

    #[test]
    fn unchanged_download_without_usage_replaces_the_previous_reading() -> Result<()> {
        let mut p = Profile::local("Test", "proxies: []");
        p.updated = 50;
        p.source = Some(Source {
            url: "https://example.invalid".into(),
            timeout_secs: 10,
            interval: 2,
            web_page: Some("https://example.invalid/home".into()),
            refreshed: Some(42),
            usage: Some(jetclash_subscription::Usage {
                download: 10,
                total: 100,
                expire: Some(123),
                ..Default::default()
            }),
            ..Default::default()
        });
        let previous = p.clone();
        let data = Downloaded {
            yaml: p.yaml.to_string(),
            name: None,
            interval_minutes: Some(90),
            web_page: None,
            usage: None,
        };
        refresh(&mut p, &previous, data)?;
        assert!(Arc::ptr_eq(&previous.yaml, &p.yaml));
        assert!(p.updated > previous.updated);
        assert_eq!(p.last_refresh(), Some(p.updated));
        assert_eq!(p.next_refresh(), Some(p.updated + 120));
        let source = p.source.unwrap();
        assert!(source.usage.is_none() && source.web_page.is_none());
        Ok(())
    }

    #[test]
    fn download_cannot_overwrite_a_concurrent_edit() {
        let mut p = Profile::local("a", "proxies: []");
        p.source = Some(Source {
            url: "https://example.invalid".into(),
            timeout_secs: 10,
            ..Default::default()
        });
        let saved = p.clone();
        p.yaml = "edited".into();
        let data = Downloaded {
            yaml: "replacement".into(),
            name: None,
            interval_minutes: None,
            web_page: None,
            usage: None,
        };
        assert!(refresh(&mut p, &saved, data).is_err());
        assert_eq!(&*p.yaml, "edited");
    }
}
