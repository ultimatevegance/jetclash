use super::{RequestKind, Route, client, fetch, run};
use anyhow::{Result, anyhow, ensure};
use serde_json::Value;
use std::{net::IpAddr, time::Duration};

const CLOUDFLARE: &str = "https://ip.api.skk.moe/cf-geoip";
pub const IP_PROVIDERS: [&str; 6] = [
    "https://api.ip.sb/geoip",
    "https://ipapi.co/json",
    "https://api.ipapi.is/",
    "https://ipwho.is/",
    CLOUDFLARE,
    "https://get.geojs.io/v1/ip/geo.json",
];

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct IpInfo {
    pub ip: String,
    pub provider: String,
    pub country_code: String,
    pub country: String,
    /// Country and subdivision, as in the original compact display.
    pub region: String,
    pub city: String,
    pub isp: String,
    pub organization: String,
    pub asn: Option<u32>,
    pub asn_organization: String,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub timezone: String,
}

/// Use one explicitly routed client. Never query another provider to fill
/// missing fields: different destinations can observe different exits.
pub fn ip<'a>(route: impl Into<Route<'a>>) -> Result<IpInfo> {
    run(async {
        let client = client(route.into(), Duration::from_secs(6), RequestKind::Address)?;
        // Retain the original three × six second upper bound.
        tokio::time::timeout(Duration::from_secs(18), async {
            let mut last = anyhow!("IP lookup failed");
            for url in IP_PROVIDERS {
                match fetch(client.get(url), 65536).await.and_then(|page| {
                    ensure!(page.status == 200, "IP lookup HTTP {}", page.status);
                    parse_ip(url, &page.body)
                }) {
                    Ok(info) => return Ok(info),
                    Err(error) => last = error,
                }
            }
            Err(last)
        })
        .await
        .map_err(|_| anyhow!("Request timed out"))?
    })
}

fn coordinate(value: &Value, bound: f64) -> Option<f64> {
    let number = value
        .as_f64()
        .or_else(|| value.as_str()?.trim().parse().ok())?;
    (number.abs() <= bound).then_some(number)
}

fn asn(value: &Value) -> Option<u32> {
    let number = if let Some(text) = value.as_str() {
        let text = text.trim();
        let digits = text.strip_prefix("AS").unwrap_or(text);
        if !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        digits.parse().ok()?
    } else {
        u32::try_from(value.as_u64()?).ok()?
    };
    (number != 0).then_some(number)
}

fn parse_ip(provider: &str, body: &str) -> Result<IpInfo> {
    let data: Value = serde_json::from_str(body).map_err(|_| anyhow!("Invalid IP response"))?;
    ensure!(
        (data["success"].is_null() || data["success"] == true)
            && (data["error"].is_null() || data["error"] == false),
        "IP lookup rejected"
    );
    let field = |keys: &[&str]| {
        keys.iter()
            .find_map(|key| {
                let s = data.pointer(key)?.as_str()?.trim();
                (!s.is_empty() && s.len() <= 256 && !s.contains(char::is_control)).then_some(s)
            })
            .unwrap_or_default()
            .to_owned()
    };
    let ip = field(&["/ip"])
        .parse::<IpAddr>()
        .map_err(|_| anyhow!("Invalid IP address"))?;
    let country = field(&["/location/country", "/country_name", "/country"]);
    let country_code = if provider == CLOUDFLARE {
        country.clone()
    } else {
        field(&["/location/country_code", "/country_code"])
    };
    let region = field(&["/location/state", "/region"]);
    let label = if country.is_empty() {
        &country_code
    } else {
        &country
    };
    let region = if *label == region || region.is_empty() {
        label.clone()
    } else {
        format!("{label} {region}").trim().to_owned()
    };
    let organization = field(&[
        "/asn/org",
        "/company/name",
        "/connection/org",
        "/connection/isp",
        "/organization_name",
        "/asOrg",
        "/org",
        "/organization",
        "/isp",
    ]);
    let isp = field(&["/isp", "/connection/isp"]);
    let geo = data.get("location").unwrap_or(&data);
    Ok(IpInfo {
        ip: ip.to_string(),
        provider: provider.to_owned(),
        country_code,
        country,
        region,
        city: field(&["/location/city", "/city"]),
        isp: if isp.is_empty() {
            organization.clone()
        } else {
            isp
        },
        organization,
        asn: ["/asn/asn", "/connection/asn", "/asn"]
            .iter()
            .find_map(|path| asn(data.pointer(path)?)),
        asn_organization: field(&[
            "/asn_organization",
            "/asn/org",
            "/connection/isp",
            "/asOrg",
            "/org",
            "/organization_name",
        ]),
        latitude: coordinate(&geo["latitude"], 90.),
        longitude: coordinate(&geo["longitude"], 180.),
        timezone: field(&["/location/timezone", "/timezone/id", "/timezone"]),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{BufRead, BufReader, Write},
        net::TcpListener,
        thread,
    };

    #[test]
    fn ip_provider_shapes() -> Result<()> {
        let fixtures = [
            r#"{"ip":"192.0.2.1","country":"Japan","country_code":"JP","region":"Kanto","city":"Tokyo","organization":"Example","asn":64512,"asn_organization":"Carrier","timezone":"Asia/Tokyo","latitude":35,"longitude":139}"#,
            r#"{"ip":"2001:db8::1","country_name":"Japan","country":"JP","country_code":"JP","region":"Kanto","city":"Tokyo","org":"Example","asn":"AS64512","timezone":"Asia/Tokyo","latitude":35,"longitude":139}"#,
            r#"{"ip":"192.0.2.1","location":{"country":"Japan","country_code":"JP","state":"Kanto","city":"Tokyo","timezone":"Asia/Tokyo","latitude":35,"longitude":139},"asn":{"asn":64512,"org":"Example"},"company":{"name":"Company"}}"#,
            r#"{"ip":"192.0.2.1","country":"Japan","country_code":"JP","region":"Kanto","city":"Tokyo","connection":{"isp":"Carrier","org":"Example","asn":64512},"timezone":{"id":"Asia/Tokyo"},"latitude":35,"longitude":139}"#,
            r#"{"ip":"192.0.2.1","country":"JP","region":"Kanto","city":"Tokyo","asOrg":"Example","asn":64512,"timezone":"Asia/Tokyo","latitude":"35","longitude":"139"}"#,
            r#"{"ip":"192.0.2.1","country":"Japan","country_code":"JP","region":"Kanto","city":"Tokyo","organization_name":"Example","organization":"AS64512 Example","asn":"64512","timezone":"Asia/Tokyo","latitude":"35","longitude":"139"}"#,
        ];
        for (url, body) in IP_PROVIDERS.into_iter().zip(fixtures) {
            let info = parse_ip(url, body)?;
            assert_eq!(info.provider, url);
            assert_eq!(info.country_code, "JP");
            assert_eq!(
                info.region,
                if url == CLOUDFLARE {
                    "JP Kanto"
                } else {
                    "Japan Kanto"
                }
            );
            assert_eq!(info.city, "Tokyo");
            assert_eq!(info.organization, "Example");
            assert_eq!(info.asn, Some(64512));
            assert_eq!(
                info.asn_organization,
                if body.contains("Carrier") {
                    "Carrier"
                } else {
                    "Example"
                }
            );
            assert_eq!(info.timezone, "Asia/Tokyo");
            assert_eq!((info.latitude, info.longitude), (Some(35.), Some(139.)));
        }
        Ok(())
    }

    #[test]
    fn invalid_or_missing_fields_never_become_defaults() -> Result<()> {
        let parse = |s| parse_ip(IP_PROVIDERS[0], s);
        for body in [
            r#"{"ip":"invalid"}"#,
            r#"{"ip":"192.0.2.1","success":false}"#,
            r#"{"ip":"192.0.2.1","error":"denied"}"#,
        ] {
            assert!(parse(body).is_err());
        }
        for body in [
            r#"{"ip":"192.0.2.1"}"#,
            r#"{"ip":"192.0.2.1","asn":"AS12x","latitude":"NaN","longitude":-181,"timezone":"bad\ntext"}"#,
            r#"{"ip":"192.0.2.1","asn":0,"latitude":91,"longitude":"inf"}"#,
        ] {
            let info = parse(body)?;
            assert_eq!(
                (info.latitude, info.longitude, info.asn),
                (None, None, None)
            );
            assert!(info.timezone.is_empty());
        }
        let info = parse(
            r#"{"ip":"192.0.2.1","latitude":"0","longitude":0,"company":{"name":"Company"}}"#,
        )?;
        assert_eq!((info.latitude, info.longitude), (Some(0.), Some(0.)));
        assert_eq!(info.organization, "Company");
        assert!(info.asn_organization.is_empty());
        Ok(())
    }

    #[test]
    fn all_fallbacks_use_the_selected_proxy() -> Result<()> {
        for system in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0")?;
            let port = listener.local_addr()?.port();
            let endpoints = [format!("HTTPS 127.0.0.1:{port}")];
            let route = if system {
                Route::System(&endpoints)
            } else {
                Route::Mihomo(port)
            };
            let worker = thread::spawn(move || -> Result<()> {
                for url in IP_PROVIDERS {
                    let (mut socket, _) = listener.accept()?;
                    socket.set_read_timeout(Some(Duration::from_secs(2)))?;
                    let mut lines = BufReader::new(&socket).lines();
                    let host = url
                        .strip_prefix("https://")
                        .unwrap()
                        .split('/')
                        .next()
                        .unwrap();
                    assert_eq!(
                        lines.next().unwrap()?,
                        format!("CONNECT {host}:443 HTTP/1.1")
                    );
                    for line in lines {
                        if line?.is_empty() {
                            break;
                        }
                    }
                    socket.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")?;
                }
                Ok(())
            });
            assert!(ip(route).is_err());
            worker.join().unwrap()?;
        }
        Ok(())
    }
}
