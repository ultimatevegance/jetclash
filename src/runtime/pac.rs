use anyhow::Result;
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    sync::mpsc::{Sender, channel},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use uuid::Uuid;

pub struct Pac {
    pub url: String,
    stop: Sender<()>,
    worker: Option<JoinHandle<()>>,
}

fn render_script(template: &str, port: u16) -> String {
    let port = port.to_string();
    template
        .replace("%proxy_host%", "127.0.0.1")
        .replace("%mixed-port%", &port)
        .replace("%socks-port%", &port)
        .replace("%http-port%", &port)
}

impl Pac {
    pub fn serve(template: &str, port: u16) -> Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let path = format!("/{}.pac", Uuid::new_v4().simple());
        let url = format!("http://{}{path}", listener.local_addr()?);
        let script = render_script(template, port);
        let (stop, rx) = channel();
        listener.set_nonblocking(true)?;
        let worker = thread::Builder::new().name("pac".into()).spawn(move || {
            loop {
                match listener.accept() {
                    Ok((client, _)) => {
                        let _ = respond(client, &path, &script);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if !matches!(
                            rx.recv_timeout(Duration::from_millis(80)),
                            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
                        ) {
                            break;
                        }
                    }
                    Err(_) => break,
                }
                if rx.try_recv().is_ok() {
                    break;
                }
            }
        })?;
        Ok(Self {
            url,
            stop,
            worker: Some(worker),
        })
    }
}
impl Drop for Pac {
    fn drop(&mut self) {
        let _ = self.stop.send(());
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn respond(mut client: TcpStream, path: &str, script: &str) -> std::io::Result<()> {
    client.set_nonblocking(false)?;
    client.set_read_timeout(Some(Duration::from_millis(400)))?;
    client.set_write_timeout(Some(Duration::from_millis(400)))?;
    // Consume all request headers. Closing a TCP socket with unread data can
    // reset the connection while the client is still reading the PAC body.
    let start = Instant::now();
    let mut input = BufReader::new(&client).take(8192);
    let mut request = String::new();
    input.read_line(&mut request)?;
    let mut line = Vec::new();
    loop {
        line.clear();
        if start.elapsed() > Duration::from_millis(400) || input.read_until(b'\n', &mut line)? == 0
        {
            return Ok(());
        }
        if line == b"\r\n" || line == b"\n" {
            break;
        }
    }
    if request.starts_with(&format!("GET {path} HTTP/1.")) {
        write!(
            client,
            "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{script}",
            script.len()
        )
    } else {
        client
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_only_known_placeholders() {
        let template = "PROXY %proxy_host%:%mixed-port%; SOCKS5 %proxy_host%:%socks-port%; \
                        PROXY localhost:%http-port%; DIRECT\n// 保留 %unknown%";
        assert_eq!(
            render_script(template, 9012),
            "PROXY 127.0.0.1:9012; SOCKS5 127.0.0.1:9012; \
             PROXY localhost:9012; DIRECT\n// 保留 %unknown%"
        );
    }

    #[test]
    fn serves_legacy_proxy_host_and_mixed_port() {
        let template = r#"function FindProxyForURL(url, host) { return "PROXY %proxy_host%:%mixed-port%; DIRECT"; }"#;
        let pac = Pac::serve(template, 8172).unwrap();
        assert!(pac.url.starts_with("http://127.0.0.1:"));
        let agent: ureq::Agent = ureq::Agent::config_builder().proxy(None).build().into();
        let script = agent
            .get(&pac.url)
            .call()
            .unwrap()
            .body_mut()
            .read_to_string()
            .unwrap();
        assert_eq!(
            script,
            r#"function FindProxyForURL(url, host) { return "PROXY 127.0.0.1:8172; DIRECT"; }"#
        );
    }

    #[test]
    fn pac_is_loopback_only_secret_and_short_lived() {
        let pac = Pac::serve(crate::data::DEFAULT_PAC, 8172).unwrap();
        let agent: ureq::Agent = ureq::Agent::config_builder().proxy(None).build().into();
        let script = agent
            .get(&pac.url)
            .call()
            .unwrap()
            .body_mut()
            .read_to_string()
            .unwrap();
        assert!(script.contains("PROXY 127.0.0.1:8172; SOCKS5 127.0.0.1:8172; DIRECT"));
        let root = pac.url.rsplit_once('/').unwrap().0.to_owned();
        assert!(matches!(
            agent.get(&root).call(),
            Err(ureq::Error::StatusCode(404))
        ));
        drop(pac);
        assert!(agent.get(&root).call().is_err());
    }
}
