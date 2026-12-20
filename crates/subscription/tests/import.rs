use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use jetclash_subscription::{Options, TransferError, Usage, fetch, normalize, parse_link};
use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    thread,
    time::Duration,
};

fn profile(input: &str) -> Value {
    serde_saphyr::from_str(&normalize(input).unwrap()).unwrap()
}

#[test]
fn upstream_typescript_differential() {
    let corpus: Vec<(String, Option<Value>)> =
        serde_json::from_str(include_str!("corpus.json")).unwrap();
    assert_eq!(corpus.len(), 46);
    for (i, (line, expected)) in corpus.iter().enumerate() {
        let got = normalize(line)
            .ok()
            .map(|yaml| serde_saphyr::from_str::<Value>(&yaml).unwrap()["proxies"][0].take());
        assert_eq!(&got, expected, "case {}", i + 1);
    }
}

#[test]
fn lists_keep_order_and_resolve_duplicate_names() {
    let list = "# list\r\nss://aes-128-gcm:test@one.test:443#PROXY\n\nsocks://two.test#Demo\nsocks://three.test#Demo\n";
    let p = profile(list);
    assert_eq!(
        p["proxy-groups"][0]["proxies"],
        json!(["PROXY", "Demo", "Demo (2)"])
    );
    assert_eq!(p["proxies"][2]["server"], "three.test");
    assert_eq!(p["rules"], json!(["MATCH,PROXY_"]));
    let mut encoded = STANDARD.encode(list);
    encoded.insert_str(16, "\r\n");
    assert_eq!(p, profile(&encoded));
    assert_eq!(p, profile(&URL_SAFE_NO_PAD.encode(list)));
}

#[test]
fn full_and_bare_yaml() {
    let raw = "# comment\r\nproxies: []\r\nrules: ['MATCH,DIRECT']\r\n";
    assert_eq!(normalize(raw).unwrap(), raw);
    let provider = "proxy-providers: {foo: {type: file, path: a.yaml}}\n";
    assert_eq!(normalize(provider).unwrap(), provider);
    let nodes = "- {name: abc, type: http, server: node.test, port: 80}\n";
    let p = profile(nodes);
    assert_eq!(p, profile(&format!("proxies:\n{nodes}")));
    assert_eq!(p["rules"][0], "MATCH,PROXY");
    for bad in [
        "",
        "foo: bar",
        "proxies: 42",
        "proxies: []",
        "proxies: [foo]",
        "- {}",
        "socks://node.test\nunknown://bad",
    ] {
        assert!(normalize(bad).is_err());
    }
}

#[test]
fn plain_and_nested_links() {
    let nested = "https://node.test/abc?token=a+b%2Fc&k=2";
    assert_eq!(parse_link(nested).unwrap(), (nested.into(), None));
    for link in [
        format!("jetclash://install-config?name=My+Plan&url={nested}"),
        format!("clash://install-config?name=My+Plan&url={nested}"),
        "clash-verge://install-config?url=https%3A%2F%2Fnode.test%2Fabc%3Ftoken%3Da%2Bb%252Fc%26k%3D2&name=My%20Plan".into(),
        "clash-verge://?url=https%253A%252F%252Fnode.test%252Fabc%253Ftoken%253Da%252Bb%25252Fc%2526k%253D2&name=My+Plan".into()
    ]{
        assert_eq!(parse_link(&link).unwrap(),(nested.into(),Some("My Plan".into())));
    }
    for bad in [
        "clash://install-config?url=file:///secret",
        "ftp://node.test",
        "clash://other?url=https://node.test",
        "https://user:secret@node.test",
        "clash-verge://install-config",
    ] {
        assert!(parse_link(bad).is_err());
    }
}

fn serve(responses: Vec<Vec<u8>>) -> (u16, thread::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = thread::spawn(move || {
        responses
            .into_iter()
            .map(|response| {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut request = String::new();
                let mut reader = BufReader::new(&stream);
                while reader.read_line(&mut request).unwrap() != 0 && !request.ends_with("\r\n\r\n")
                {
                }
                stream.write_all(&response).unwrap();
                request
            })
            .collect()
    });
    (port, task)
}

#[test]
fn ten_redirects_are_allowed_but_an_eleventh_is_not_sent() {
    for success in [true, false] {
        let mut responses: Vec<_> = (1..=11)
            .map(|i| {
                format!("HTTP/1.1 302 Found\r\nLocation: /{i}\r\nConnection: close\r\n\r\n")
                    .into_bytes()
            })
            .collect();
        if success {
            responses[10] =
                b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nsocks://node.test".to_vec();
        }
        let (port, requests) = serve(responses);
        let result = fetch(&format!("http://127.0.0.1:{port}/0"), &Options::default());
        if success {
            result.unwrap();
        } else {
            assert_eq!(result.err().unwrap().to_string(), "too many redirects");
        }
        assert!(requests.join().unwrap()[10].starts_with("GET /10 "));
    }
}

#[test]
fn duplicate_locations_are_rejected_before_following_either() {
    let (port, task) = serve(vec![
        b"HTTP/1.1 302 Found\r\nLocation: /secret\r\nLocation: /other\r\nConnection: close\r\n\r\n"
            .to_vec(),
    ]);
    let result = fetch(&format!("http://127.0.0.1:{port}/"), &Options::default());
    assert_eq!(result.err().unwrap().to_string(), "invalid redirect");
    task.join().unwrap();
}

#[test]
fn full_get_rejects_partial_and_other_success_responses() {
    let body = "proxies: []\nrules: ['MATCH,DIRECT']\n";
    let range = format!("cOnTeNt-RaNgE: bytes 0-{}/512\r\n", body.len() - 1);
    let cases = [(206, &*range), (206, ""), (200, &*range), (203, "")];
    let results = cases.map(|(status, header)| {
        let response = format!(
            "HTTP/1.1 {status} Fixture\r\n{header}Content-Length: {}\r\n\
             Profile-Title: private-title\r\nSubscription-Userinfo: download=99\r\n\r\n{body}",
            body.len()
        );
        let (port, task) = serve(vec![response.into_bytes()]);
        let result = fetch(
            &format!("http://127.0.0.1:{port}/?token=private-query"),
            &Options::default(),
        );
        task.join().unwrap();
        let Err(error) = result else { return false };
        assert!(!format!("{error:?}").contains("private-"));
        match error.downcast_ref::<TransferError>() {
            Some(TransferError::Status(code)) => status != 200 && *code == status,
            Some(TransferError::Body) => status == 200,
            _ => false,
        }
    });
    assert_eq!(results, [true; 4], "cases: {cases:?}");
}

#[test]
fn direct_redirect_headers_and_gzip() {
    let mut data = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    data.write_all("\u{feff}socks://node.test".as_bytes())
        .unwrap();
    let mut response=b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Disposition: attachment; filename=\"fallback\"; filename*=UTF-8''Demo%20Plan.yaml\r\nX-Amz-Meta-Subscription-Userinfo: upload=3; download=9007199254740993; total=18446744073709551615; expire=1700000000\r\nProfile-Update-Interval: 3\r\nConnection: close\r\n\r\n".to_vec();
    response.extend(data.finish().unwrap());
    let (port, requests) = serve(vec![
        b"HTTP/1.1 302 Found\r\nLocation: /next\r\nConnection: close\r\n\r\n".to_vec(),
        response,
    ]);
    let result = fetch(
        &format!("http://127.0.0.1:{port}/first&k=1"),
        &Options {
            user_agent: "test-client".into(),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(result.name.as_deref(), Some("Demo Plan.yaml"));
    assert_eq!(
        result.usage,
        Some(Usage {
            upload: 3,
            download: 9007199254740993,
            total: u64::MAX,
            expire: Some(1700000000)
        })
    );
    assert_eq!(result.interval_minutes, Some(180));
    assert_eq!(result.yaml, normalize("socks://node.test").unwrap());
    let requests = requests.join().unwrap();
    assert!(requests[0].starts_with("GET /first?k=1 "));
    assert!(requests[1].starts_with("GET /next "));
    for request in requests {
        let request = request.to_ascii_lowercase();
        assert!(request.contains("user-agent: test-client"));
        assert!(!request.contains("referer:"));
    }
}

#[test]
fn cancellation_during_response_stops_redirect_before_io() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let revoked = Arc::new(AtomicBool::new(false));
    let cancel = revoked.clone();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut request = String::new();
        let mut reader = BufReader::new(&stream);
        while !request.ends_with("\r\n\r\n") {
            assert_ne!(reader.read_line(&mut request).unwrap(), 0);
        }
        cancel.store(true, Ordering::Release);
        stream
            .write_all(b"HTTP/1.1 302 Found\r\nLocation: /next\r\nConnection: close\r\n\r\n")
            .unwrap();
        listener
    });
    let result = jetclash_subscription::fetch_cancellable(
        &format!("http://127.0.0.1:{port}/first"),
        &Options {
            timeout_secs: 2,
            ..Default::default()
        },
        &|| revoked.load(Ordering::Acquire),
    );
    let listener = server.join().unwrap();
    listener.set_nonblocking(true).unwrap();
    assert!(matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));
    assert_eq!(result.err().unwrap().to_string(), "subscription cancelled");
}

#[test]
fn system_proxy_and_provider_page() {
    use jetclash_subscription::Proxy;
    let (port, requests) = serve(vec![
        b"HTTP/1.1 200 OK\r\nProfile-Web-Page-Url: https://provider.invalid/account\r\nConnection: close\r\n\r\nsocks://node.test".to_vec(),
        b"HTTP/1.1 302 Found\r\nLocation: https://127.0.0.1/next\r\nConnection: close\r\n\r\n".to_vec(),
    ]);
    let options = Options {
        proxy: Proxy::System {
            http: Some(format!("127.0.0.1:{port}")),
            https: None,
        },
        ..Default::default()
    };
    let data = fetch("http://127.0.0.1/profile", &options).unwrap();
    assert_eq!(
        data.web_page.as_deref(),
        Some("https://provider.invalid/account")
    );
    let error = fetch("http://127.0.0.1/secret", &options).err().unwrap();
    assert!(
        error
            .to_string()
            .contains("Required system proxy unavailable")
    );
    assert!(!format!("{error:?}").contains("secret"));
    let requests = requests.join().unwrap();
    assert!(requests[0].starts_with("GET http://127.0.0.1/profile "));
}

#[test]
fn trusted_https_redirect_uses_only_the_selected_system_proxy() {
    use jetclash_subscription::Proxy;
    let redirect = b"HTTP/1.1 302 Found\r\nLocation: https://cdn.example.com/target?signature=private\r\nSet-Cookie: secret=1\r\nConnection: close\r\n\r\n";
    let (http, starts) = serve(vec![redirect.to_vec(); 2]);
    let (https, tunnels) = serve(vec![
        b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n".to_vec(),
    ]);
    for secure in [None, Some(format!("127.0.0.1:{https}"))] {
        let expected = if secure.is_some() {
            "subscription request failed"
        } else {
            "Required system proxy unavailable"
        };
        let options = Options {
            user_agent: "private-agent".into(),
            proxy: Proxy::System {
                http: Some(format!("127.0.0.1:{http}")),
                https: secure,
            },
            trusted_redirect_hosts: vec!["cdn.example.com".into()],
            timeout_secs: 2,
        };
        let error = fetch("http://source.invalid/feed?token=secret", &options)
            .err()
            .unwrap();
        assert!(error.to_string().contains(expected), "{error:?}");
        for sensitive in ["example.com", "source.invalid", "secret", "private"] {
            assert!(!format!("{error:?}").contains(sensitive));
        }
    }
    assert!(starts.join().unwrap()[0].contains("private-agent"));
    let tunnel = &tunnels.join().unwrap()[0];
    assert!(tunnel.starts_with("CONNECT cdn.example.com:443 "));
    for sensitive in ["private", "secret", "referer:", "cookie:", "authorization:"] {
        assert!(!tunnel.to_ascii_lowercase().contains(sensitive));
    }
}

#[test]
fn unsafe_provider_page_is_ignored() {
    for page in [
        "file:///etc/passwd",
        "javascript:alert(1)",
        "https://user:secret@example.invalid",
        "http://@example.invalid/",
        "https:///example.invalid",
        "https:example.invalid/path://other.invalid",
        "https://example.invalid\\path",
        "https://exam ple.invalid",
        "/account",
    ] {
        let (port, requests) = serve(vec![format!(
            "HTTP/1.1 200 OK\r\nProfile-Web-Page-Url: {page}\r\nConnection: close\r\n\r\nsocks://node.test"
        ).into_bytes()]);
        let data = fetch(&format!("http://127.0.0.1:{port}/"), &Options::default()).unwrap();
        assert!(data.web_page.is_none());
        requests.join().unwrap();
    }
}

#[test]
fn explicit_loopback_proxy() {
    let (port,requests)=serve(vec![b"HTTP/1.1 200 OK\r\nProfile-Title: base64:RGVtbw==\r\nProfile-Update-Interval: 18446744073709551615\r\nConnection: close\r\n\r\nsocks://node.test".to_vec()]);
    let result = fetch(
        "http://node.invalid/profile",
        &Options {
            proxy: jetclash_subscription::Proxy::Mihomo(port),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(result.name.as_deref(), Some("Demo"));
    assert_eq!(result.usage, None);
    assert_eq!(result.interval_minutes, None);
    let requests = requests.join().unwrap();
    assert!(requests[0].starts_with("GET http://node.invalid/profile "));
    assert!(
        requests[0]
            .to_ascii_lowercase()
            .contains(concat!("user-agent: jetclash/", env!("CARGO_PKG_VERSION")))
    );
}

#[test]
fn bounded_and_redacted() {
    for (response, expected) in [
        (
            "302 Found\r\nLocation: http://127.0.0.1:1/secret\r\n\r\n",
            "unsafe",
        ),
        ("302 Found\r\nLocation: file:///secret\r\n\r\n", "unsafe"),
        ("403 secret\r\n\r\nsecret", "403"),
        ("200 OK\r\nContent-Length: 8388609\r\n\r\n", "too large"),
        ("200 OK\r\n\r\nproxies: [secret", "invalid"),
    ] {
        let (port, task) = serve(vec![format!("HTTP/1.1 {response}").into_bytes()]);
        let error = fetch(
            &format!("http://127.0.0.1:{port}/secret"),
            &Options::default(),
        )
        .err()
        .unwrap();
        let message = format!("{error:?}");
        assert!(!message.contains("secret"));
        assert!(message.contains(expected));
        task.join().unwrap();
    }
    assert!(normalize(&"x".repeat(8388609)).is_err());
    assert!(normalize(&format!("socks://node.test#{}", "a".repeat(65536))).is_err());
}
