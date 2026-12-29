use super::*;
use std::{
    collections::HashSet,
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::Instant,
};

#[test]
fn scopes_match_targets_without_conflicting_with_other_services() {
    let ids: HashSet<_> = Target::all().map(Target::id).collect();
    assert_eq!(ids.len(), 15);
    assert_eq!(Request::All.targets().count(), 15);
    for service in Service::ALL {
        let group = Request::Service(service);
        assert_eq!(group.targets().collect::<Vec<_>>(), service.targets());
        assert!(group.overlaps(Request::All));
        assert!(!group.overlaps(Request::One(Target::Reputation)));
        for item in service.targets() {
            assert!(Request::One(item).overlaps(group));
            assert!(group.overlaps(Request::One(item)));
        }
    }
    assert!(!Request::Service(Service::Claude).overlaps(Request::Service(Service::ChatGpt)));
}

#[test]
fn reputation_handles_zero_unknown_and_untrusted_fields() {
    let data = br#"{"ip":"2001:db8::42","isp":{"org":"Demo","asn":"AS64512"},
        "location":{"country_code":"jp","city":"Tokyo"},
        "risk":{"risk_score":0,"is_proxy":false,"is_datacenter":true,"is_tor":null,"is_vpn":true},
        "private":"NEVER-SAVE-THIS"}"#;
    let p = network::profile(data).unwrap();
    assert_eq!(p.risk, Some(0));
    assert_eq!(p.country.as_deref(), Some("JP"));
    assert_eq!(p.asn, Some(64512));
    assert_eq!(p.datacenter, Some(true));
    assert_eq!(p.vpn, Some(true));
    assert_eq!(p.proxy, Some(false));
    assert!(p.tor.is_none() && p.mobile.is_none());
    let finding = Finding {
        target: Target::Reputation,
        result: Observation::Reputation(p),
    };
    assert!(finding.valid() && finding.sensitive());
    let json = serde_json::to_string(&finding).unwrap();
    assert!(!json.contains("NEVER-SAVE"));
    assert_eq!(finding, serde_json::from_str(&json).unwrap());
    let p = network::profile(
        br#"{"ip":"192.0.2.88","isp":{"asn":64513,"org":"bad\nvalue"},
        "location":{"country_code":"fake"},"risk":{"risk_score":133,"is_mobile":"true"}}"#,
    )
    .unwrap();
    assert!(p.risk.is_none() && p.org.is_none() && p.country.is_none() && p.mobile.is_none());
    assert_eq!(p.asn, Some(64513));
    assert!(network::profile(br#"{"ip":"not an IP"}"#).is_err());
    assert!(network::profile(b"<html>").is_err());
}

#[test]
fn regions_require_per_service_evidence_and_correct_address_family() {
    let edge = network::edge(b"ip=203.0.113.40\r\nloc=us\r\n").unwrap();
    let row = Finding {
        target: Target::Region(Service::Claude),
        result: edge,
    };
    assert!(row.valid());
    assert_eq!(row.level(), Level::Pass);
    for bad in ["loc=UNKNOWN", "loc=XX", "status=ok", "loc=ZZ", "loc=1A"] {
        assert!(network::edge(bad.as_bytes()).is_err());
    }
    for s in Service::ALL {
        assert_eq!(regions::listed(s, "UA"), None);
        assert_eq!(regions::listed(s, "JP"), Some(true));
        assert_eq!(regions::listed(s, "CN"), Some(false));
    }
    assert_eq!(regions::listed(Service::ChatGpt, "MM"), Some(true));
    assert_eq!(regions::listed(Service::Claude, "MM"), Some(false));
    let raw = br#"{"country_code":"AU","ip":"192.0.2.14"}"#;
    assert_eq!(network::family(raw, false).as_deref(), Some("AU"));
    assert_eq!(network::family(raw, true), None);
    let dual = |v6: Option<&str>| {
        Finding {
            target: Target::DualStack,
            result: Observation::DualStack {
                v4: Some("US".into()),
                v6: v6.map(str::to_string),
            },
        }
        .level()
    };
    assert_eq!(dual(None), Level::Info);
    assert_eq!(dual(Some("SG")), Level::Warning);
    assert_eq!(dual(Some("US")), Level::Pass);
}

#[test]
fn anonymous_headers_do_not_confirm_sign_in_or_model_access() {
    let service = Service::ChatGpt;
    let header = |target, code| Finding {
        target,
        result: Observation::Http { code, ms: 5 },
    };
    assert_eq!(header(Target::Api(service), 401).level(), Level::Pass);
    assert_eq!(header(Target::Login(service), 401).level(), Level::Warning);
    assert_eq!(header(Target::Web(service), 302).level(), Level::Pass);
    for code in [302, 403, 407, 429] {
        assert_eq!(header(Target::Api(service), code).level(), Level::Warning);
    }
    assert_eq!(header(Target::Api(service), 503).level(), Level::Failed);
    assert!(!header(Target::Region(service), 200).valid());
    assert!(!header(Target::Web(service), 999).valid());
}

#[test]
fn proxy_values_are_never_returned_or_executed() {
    let route = Route::Mihomo(7890);
    let url = Some("http://demo:password@127.0.0.1:7890");
    assert_eq!(local::signal(route, None, None), ProxyEnv::Absent);
    assert_eq!(local::signal(route, url, None), ProxyEnv::LocalMatch);
    assert_eq!(local::signal(route, url, Some("foo, *")), ProxyEnv::Bypass);
    assert_eq!(
        local::signal(Route::Direct, url, None),
        ProxyEnv::Configured
    );
    assert_eq!(
        local::signal(route, Some("bad-url"), None),
        ProxyEnv::Invalid
    );
    let json = serde_json::to_string(&local::signal(route, url, None)).unwrap();
    assert!(!json.contains("password") && !json.contains("7890"));
}

#[test]
fn all_requests_use_the_selected_connect_proxy_and_never_follow_a_refusal() -> Result<()> {
    // This fixture never opens an upstream socket. It counts all shared
    // and service hosts, including two trace requests and two IP families.
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    listener.set_nonblocking(true)?;
    let done = AtomicBool::new(false);
    let (rows, mut hosts) = thread::scope(|scope| {
        let server = scope.spawn(|| {
            let mut result = Vec::new();
            let start = Instant::now();
            while !done.load(Ordering::Relaxed) && start.elapsed() < Duration::from_secs(8) {
                if let Ok((mut socket, _)) = listener.accept() {
                    socket.set_nonblocking(false).unwrap();
                    socket
                        .set_read_timeout(Some(Duration::from_secs(1)))
                        .unwrap();
                    let mut lines = BufReader::new(&socket).lines();
                    result.push(lines.next().unwrap().unwrap());
                    for line in lines {
                        let line = line.unwrap();
                        if line.is_empty() {
                            break;
                        }
                        assert!(!line.to_ascii_lowercase().contains("authorization"));
                    }
                    socket
                        .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                        .unwrap();
                } else {
                    thread::sleep(Duration::from_millis(2));
                }
            }
            result
        });
        let rows = check(
            Route::Mihomo(port),
            Request::All,
            Duration::from_secs(2),
            || false,
        );
        done.store(true, Ordering::Relaxed);
        (rows, server.join().unwrap())
    });
    let rows = rows?;
    assert_eq!(rows.len(), 15);
    let mut expected = [
        "api.ipquery.io",
        "ipv4.geojs.io",
        "ipv6.geojs.io",
        "claude.ai",
        "claude.ai",
        "platform.claude.com",
        "api.anthropic.com",
        "chatgpt.com",
        "chatgpt.com",
        "auth.openai.com",
        "api.openai.com",
    ]
    .map(|host| format!("CONNECT {host}:443 HTTP/1.1"));
    hosts.sort();
    expected.sort();
    assert_eq!(hosts, expected);
    for row in rows {
        assert!(row.valid());
        match row.target {
            Target::Dns(_) => assert_eq!(row.result, Observation::ProxyDns),
            Target::Cli(_) | Target::ProxyEnv => {}
            _ => assert_eq!(row.level(), Level::Failed),
        }
    }
    Ok(())
}

#[test]
fn cancellation_drops_an_inflight_connect_and_refuses_invalid_routes() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    listener.set_nonblocking(true)?;
    let held = std::cell::RefCell::new(None);
    let start = Instant::now();
    let got = std::cell::Cell::new(false);
    let result = check(
        Route::Mihomo(port),
        Request::One(Target::Web(Service::Claude)),
        Duration::from_secs(4),
        || {
            if let Ok((socket, _)) = listener.accept() {
                got.set(true);
                *held.borrow_mut() = Some(socket);
            }
            got.get()
        },
    );
    assert!(got.get() && result.is_err() && start.elapsed() < Duration::from_secs(3));
    assert!(
        check(
            Route::System(&[]),
            Request::All,
            Duration::from_secs(2),
            || false
        )
        .is_err()
    );
    assert!(
        check(
            Route::Mihomo(0),
            Request::All,
            Duration::from_secs(2),
            || false
        )
        .is_err()
    );
    Ok(())
}
