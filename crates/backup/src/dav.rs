use super::{Entry, MAX_ARCHIVE, MAX_ENTRIES, Store, bounded, valid};
use anyhow::{Result, anyhow, ensure};
use reqwest::{
    Method,
    blocking::{Client, RequestBuilder, Response},
    redirect::Policy,
};
use roxmltree::{Document, Node, ParsingOptions};
use std::{
    collections::HashSet,
    time::{Duration, UNIX_EPOCH},
};
use url::{Host, Url};

const MAX_XML: u64 = 4 * 1024 * 1024;

#[test]
fn reject_dtd_without_echoing_contents() {
    let store = WebDav::new("http://127.0.0.1", "user", "secret").unwrap();
    let xml = br#"<!DOCTYPE multistatus [<!ENTITY a "secret">]><multistatus xmlns="DAV:">&a;</multistatus>"#;
    let err = store.parse(xml).unwrap_err();
    assert_eq!(format!("{err:?}"), "invalid WebDAV XML");
}
const PROPERTIES: &str = r#"<propfind xmlns="DAV:"><prop><resourcetype/><getcontentlength/><getlastmodified/></prop></propfind>"#;

/// Basic authentication to a dedicated collection. Credentials stay in memory.
pub struct WebDav {
    base: Url,
    client: Client,
    user: String,
    password: String,
}

fn clean(url: &Url) -> bool {
    url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
}

impl WebDav {
    pub fn new(url: &str, username: &str, password: &str) -> Result<Self> {
        let mut base = Url::parse(url).map_err(|_| anyhow!("invalid WebDAV URL"))?;
        ensure!(
            clean(&base)
                && !username.contains(':')
                && !url.contains('\\')
                && !url.chars().any(char::is_control),
            "invalid WebDAV configuration"
        );
        if base.scheme() == "http" && base.host_str() == Some("localhost") {
            base.set_host(Some("127.0.0.1"))
                .map_err(|_| anyhow!("invalid loopback URL"))?;
        }
        let loopback = match base.host() {
            Some(Host::Ipv4(ip)) => ip.is_loopback(),
            Some(Host::Ipv6(ip)) => ip.is_loopback(),
            _ => false,
        };
        ensure!(
            base.scheme() == "https" || (base.scheme() == "http" && loopback),
            "WebDAV requires HTTPS outside loopback"
        );
        if !base.path().ends_with('/') {
            base.path_segments_mut()
                .map_err(|_| anyhow!("invalid WebDAV path"))?
                .push("");
        }
        let client = Client::builder()
            .no_proxy()
            .redirect(Policy::none())
            .referer(false)
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .no_zstd()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(90))
            .build()
            .map_err(|_| anyhow!("WebDAV client initialization failed"))?;
        Ok(Self {
            base,
            client,
            user: username.into(),
            password: password.into(),
        })
    }
    fn request(&self, method: Method, name: &str) -> RequestBuilder {
        let mut url = self.base.clone();
        if !name.is_empty() {
            url.path_segments_mut()
                .expect("HTTP URL")
                .pop_if_empty()
                .push(name);
        }
        self.client
            .request(method, url)
            .basic_auth(&self.user, Some(&self.password))
    }

    fn upload(&self, name: &str, data: Vec<u8>) -> RequestBuilder {
        self.request(Method::PUT, name)
            .header("If-None-Match", "*")
            .header("Content-Type", "application/zip")
            .body(data)
    }

    fn child_name(&self, href: &str) -> Option<String> {
        if href.len() > 4096 || href.contains('\\') || href.chars().any(char::is_control) {
            return None;
        }
        for segment in href.split('/') {
            let decoded = percent_encoding::percent_decode_str(segment)
                .decode_utf8()
                .ok()?;
            if matches!(decoded.as_ref(), "." | "..") || decoded.contains(['/', '\\', '%']) {
                return None;
            }
        }
        let url = self.base.join(href).ok()?;
        if !clean(&url) || url.origin() != self.base.origin() {
            return None;
        }
        let child = url.path().strip_prefix(self.base.path())?;
        let name = percent_encoding::percent_decode_str(child)
            .decode_utf8()
            .ok()?;
        valid(&name).then(|| name.into_owned())
    }

    fn parse(&self, data: &[u8]) -> Result<Vec<Entry>> {
        let text = std::str::from_utf8(data).map_err(|_| anyhow!("invalid WebDAV encoding"))?;
        let xml = Document::parse_with_options(
            text,
            ParsingOptions {
                allow_dtd: false,
                nodes_limit: 100_000,
                ..Default::default()
            },
        )
        .map_err(|_| anyhow!("invalid WebDAV XML"))?;
        let root = xml.root_element();
        ensure!(
            root.has_tag_name(("DAV:", "multistatus")),
            "invalid WebDAV listing"
        );
        let mut entries = Vec::new();
        let mut seen = HashSet::new();
        for response in root
            .children()
            .filter(|n| n.has_tag_name(("DAV:", "response")))
        {
            let Some(name) = field(response, "href").and_then(|s| self.child_name(s)) else {
                continue;
            };
            let mut size = None;
            let mut modified = None;
            let mut collection = false;
            for group in response
                .children()
                .filter(|n| n.has_tag_name(("DAV:", "propstat")))
            {
                if field(group, "status").and_then(|s| s.split_whitespace().nth(1)) != Some("200") {
                    continue;
                }
                if let Some(props) = group.children().find(|n| n.has_tag_name(("DAV:", "prop"))) {
                    collection |= props
                        .descendants()
                        .any(|n| n.has_tag_name(("DAV:", "collection")));
                    if let Some(value) = field(props, "getcontentlength") {
                        size = value.parse::<u64>().ok();
                    }
                    if let Some(value) = field(props, "getlastmodified") {
                        modified = httpdate::parse_http_date(value)
                            .ok()
                            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                            .map(|d| d.as_secs());
                    }
                }
            }
            if !collection
                && let Some(size) = size
                && seen.insert(name.clone())
            {
                ensure!(entries.len() < MAX_ENTRIES, "too many WebDAV backups");
                entries.push(Entry {
                    name,
                    size,
                    modified,
                });
            }
        }
        Ok(entries)
    }
}

fn field<'a>(node: Node<'a, '_>, name: &str) -> Option<&'a str> {
    node.children()
        .find(|n| n.has_tag_name(("DAV:", name)))?
        .text()
        .map(str::trim)
}

fn send(request: RequestBuilder, expected: &[u16]) -> Result<Response> {
    let response = request.send().map_err(|e| {
        if e.is_timeout() {
            anyhow!("WebDAV timeout")
        } else {
            anyhow!("WebDAV request failed")
        }
    })?;
    let code = response.status().as_u16();
    ensure!(expected.contains(&code), "WebDAV HTTP {code}");
    Ok(response)
}

impl Store for WebDav {
    fn entries(&self) -> Result<Vec<Entry>> {
        let request = self
            .request(Method::from_bytes(b"PROPFIND")?, "")
            .header("Depth", "1")
            .header("Content-Type", "application/xml; charset=utf-8")
            .body(PROPERTIES);
        let response = send(request, &[207])?;
        self.parse(&bounded(response, MAX_XML)?)
    }
    fn get(&self, name: &str) -> Result<Vec<u8>> {
        bounded(send(self.request(Method::GET, name), &[200])?, MAX_ARCHIVE)
    }
    fn put(&self, name: &str, data: Vec<u8>) -> Result<()> {
        let request = self.upload(name, data);
        let retry = request
            .try_clone()
            .ok_or_else(|| anyhow!("invalid WebDAV upload"))?;
        let response = send(request, &[200, 201, 204, 409])?;
        if response.status() == 409 {
            send(self.request(Method::from_bytes(b"MKCOL")?, ""), &[201, 405])?;
            send(retry, &[200, 201, 204])?;
        }
        Ok(())
    }
    fn remove(&self, name: &str) -> Result<()> {
        send(self.request(Method::DELETE, name), &[200, 204])?;
        Ok(())
    }
}
