use super::*;
use std::{
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    thread,
};

fn page(status: u16, body: &str) -> Page {
    Page {
        status,
        body: body.into(),
        path: "/".into(),
    }
}

#[test]
fn preview_uses_probe_order_without_paths_or_query_strings() {
    for ((name, host), &(_, expected_name, url)) in media_targets().zip(SERVICES) {
        assert_eq!(name, expected_name);
        assert_eq!(Some(host), Url::parse(url).unwrap().host_str(), "{name}");
    }
}

#[test]
fn single_check_accepts_only_known_names_and_valid_proxy_ports() {
    assert_eq!(
        media_one("unknown", Some(0)).unwrap_err().to_string(),
        "Unknown service"
    );
    for name in services() {
        assert_eq!(
            media_one(&name, Some(0)).unwrap_err().to_string(),
            "Invalid proxy port"
        );
    }
}

#[test]
fn explicit_denials_override_success_markers() {
    let mut disney = page(200, r#"{"inSupportedLocation":true}"#);
    disney.path = "/unavailable".into();
    assert_eq!(interpret(Disney, &disney).status, "blocked");
    assert_eq!(
        interpret(Ios, &page(403, "Disallowed ISP")).detail,
        "Disallowed ISP"
    );
    let error = page(200, r#"{"requires_cookie_consent":true,"error":"denied"}"#);
    assert_eq!(interpret(Web, &error).status, "error");
}

#[test]
fn unlock_fixtures() {
    for (service, body, status, region) in [
        (Mainland, r#"{"code":0}"#, "ok", ""),
        (HkMcTw, r#"{"code":-10403}"#, "blocked", ""),
        (Mainland, r#"{"code":-412}"#, "error", ""),
        (
            Ios,
            "You may be connected to a disallowed ISP",
            "blocked",
            "",
        ),
        (
            Ios,
            "Request is not allowed. Please try again later.",
            "limited",
            "",
        ),
        (
            Web,
            r#"{"error":{"code":"unsupported_country_region_territory"}}"#,
            "blocked",
            "",
        ),
        (Web, r#"{"requires_cookie_consent":false}"#, "ok", ""),
        (Web, r#"{"error":"bad request"}"#, "error", ""),
        (Claude, "ip=192.0.2.1\nloc=hk\r\n", "blocked", "HK"),
        (Claude, "loc=US\n", "ok", "US"),
        (Gemini, r#",2,1,200,"CHN""#, "blocked", "CHN"),
        (Gemini, r#",2,1,200,"HKG""#, "ok", "HKG"),
        (Gemini, r#",2,1,200,"MAC""#, "ok", "MAC"),
        (Gemini, r#",2,1,200,"USA""#, "ok", "USA"),
        (
            Youtube,
            r#"YouTube Premium is not available in your region "GL":"CN""#,
            "blocked",
            "CN",
        ),
        (
            Youtube,
            "Ad-free <div id='country-code'> jp </div>",
            "ok",
            "JP",
        ),
        (Bahamut, r#"{"animeSn":37783}"#, "ok", ""),
        (Bahamut, r#"{"error":"地區限制"}"#, "blocked", ""),
        (Disney, r#"{"region":"CA"}"#, "limited", "CA"),
        (
            Disney,
            r#"{"countryCode":"CA","inSupportedLocation":true}"#,
            "ok",
            "CA",
        ),
        (
            Disney,
            r#"{"region":"JP","inSupportedLocation":false}"#,
            "blocked",
            "JP",
        ),
        (
            Prime,
            r#"{"currentTerritory":"DE","isServiceRestricted":false}"#,
            "ok",
            "DE",
        ),
        (Prime, r#"{"isServiceRestricted":true}"#, "blocked", ""),
        (Spotify, r#"{"countryCode": "gb"}"#, "ok", "GB"),
        (Spotify, "Not available in your country", "blocked", ""),
        (Tiktok, r#"{"region":"tw-zh"}"#, "ok", "TW"),
        (Tiktok, "TikTok is not available", "blocked", ""),
    ] {
        let actual = interpret(service, &page(200, body));
        assert_eq!(
            (actual.status.as_str(), actual.region.as_str()),
            (status, region),
            "{body}"
        );
    }
}

#[test]
fn malformed_responses_and_http_failures_do_not_pass() {
    assert_eq!(services().len(), 13);
    for &(service, name, _) in SERVICES {
        for (code, expected) in [
            (200, "error"),
            (403, "blocked"),
            (451, "blocked"),
            (429, "error"),
            (503, "error"),
        ] {
            let row = interpret(service, &page(code, "<html>private fixture</html>"));
            assert_eq!(row.status, expected, "{name}: {code}");
            assert!(!row.detail.contains("private"));
        }
    }
}

#[test]
fn netflix_catalog() {
    let mut title = page(200, "<title>Watch | Netflix</title>");
    let missing = page(404, "");
    assert_eq!(netflix(&title, &missing).status, "error");
    title.path = "/ca-en/title/81280792".into();
    let check = netflix(&title, &missing);
    assert_eq!(check.status, "ok");
    assert_eq!(check.region, "CA");
    assert_eq!(netflix(&missing, &missing).status, "limited");
    assert_eq!(netflix(&title, &page(403, "")).status, "blocked");
    assert_eq!(netflix(&missing, &page(500, "")).status, "error");
}

fn local_http(reply: &'static str) -> (u16, thread::JoinHandle<String>) {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port();
    let worker = thread::spawn(move || {
        let (mut socket, _) = server.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut lines = BufReader::new(&socket).lines();
        let first = lines.next().unwrap().unwrap();
        for line in lines {
            if line.unwrap().is_empty() {
                break;
            }
        }
        socket.write_all(reply.as_bytes()).unwrap();
        first
    });
    (port, worker)
}

#[test]
fn single_check_uses_local_proxy_and_preserves_failure_row() -> Result<()> {
    // Reject CONNECT on loopback before any TLS or upstream connection.
    let (port, worker) = local_http("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
    let row = media_one("Claude", Some(port))?;
    assert_eq!(worker.join().unwrap(), "CONNECT claude.ai:443 HTTP/1.1");
    assert_eq!(row.name, "Claude");
    assert_eq!(row.status, "error");
    assert!(!row.detail.contains("claude.ai"));
    Ok(())
}

#[test]
fn loopback_proxy_and_redaction() -> Result<()> {
    let (port, worker) = local_http("HTTP/1.1 204 No Content\r\n\r\n");
    latency("http://example.invalid/check", Some(port), 2000)?;
    assert_eq!(
        worker.join().unwrap(),
        "GET http://example.invalid/check HTTP/1.1"
    );
    let (port, worker) = local_http("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
    let error = latency(&format!("http://127.0.0.1:{port}/?private"), None, 2000).unwrap_err();
    assert_eq!(format!("{error:#}"), "HTTP 502");
    assert_eq!(worker.join().unwrap(), "GET /?private HTTP/1.1");
    for url in [
        "file:///private",
        "https://user:private@example.invalid/",
        "private",
    ] {
        assert!(!format!("{:#}", latency(url, None, 1000).unwrap_err()).contains("private"));
    }
    Ok(())
}

#[test]
fn chunked_body_limit() {
    let (port, worker) = local_http(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n",
    );
    let result = run(async {
        let http = client(Route::Direct, TIMEOUT, RequestKind::Site { secure: false })?;
        fetch(http.get(format!("http://127.0.0.1:{port}/")), 4).await
    });
    assert_eq!(result.err().unwrap().to_string(), "Response too large");
    worker.join().unwrap();
}
