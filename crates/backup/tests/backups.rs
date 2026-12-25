use jetclash_backup::{Backups, Local, WebDav};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    thread,
};

const STATE: &[u8] = br#"{"profiles":["https://fake:secret@example.invalid"],"prefs":{}}"#;

#[test]
fn local_round_trip() -> anyhow::Result<()> {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("backups");
    let local = Local::new(&dir);
    let entry = local.create(STATE)?;
    let exported = tmp.path().join("export.zip");
    local.export(&entry.name, &exported)?;
    assert_eq!(entry.size, exported.metadata()?.len());
    assert!(local.export(&entry.name, &exported).is_err());
    let imported = local.import(&exported)?;
    assert_ne!(entry.name, imported.name);
    assert_eq!(local.list()?.len(), 2);
    local.delete(&entry.name)?;
    assert_eq!(local.restore(&imported.name)?, STATE);
    assert!(local.restore(&entry.name).is_err());
    assert!(!dir.join("state.json").exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(exported.metadata()?.permissions().mode() & 0o777, 0o600);
        assert_eq!(dir.metadata()?.permissions().mode() & 0o777, 0o700);
    }
    Ok(())
}

#[test]
fn reject_malformed_archives() -> anyhow::Result<()> {
    let tmp = tempfile::tempdir()?;
    let local = Local::new(tmp.path());
    let entry = local.create(&vec![b'a'; 1_000_000])?;
    assert_eq!(local.restore(&entry.name)?, vec![b'a'; 1_000_000]);
    let file = tmp.path().join(&entry.name);
    let zip = fs::read(&file)?;
    let central = zip.len() - 78;
    for (offset, value) in [
        (30, b"../bad.txt".as_slice()),
        (central + 46, b"../bad.txt"),
        (central + 40, &[0, 0xa0]),
        (14, &[9, 8, 7, 6]),
        (central - 2, &[12, 34]),
        (zip.len() - 12, &[2, 0]),
        (6, &[1]),
    ] {
        let mut data = zip.clone();
        data[offset..offset + value.len()].copy_from_slice(value);
        fs::write(&file, data)?;
        assert!(local.restore(&entry.name).is_err(), "offset {offset}");
    }
    for size in [10u32, u32::MAX] {
        let mut data = zip.clone();
        for offset in [22, central + 24] {
            data[offset..offset + 4].copy_from_slice(&size.to_le_bytes());
        }
        fs::write(&file, data)?;
        assert!(local.import(&file).is_err());
    }
    fs::File::create(&file)?.set_len(70 * 1024 * 1024)?;
    assert!(local.import(&file).is_err());
    assert_eq!(local.list()?.len(), 1);
    Ok(())
}

#[cfg(unix)]
#[test]
fn no_symlinks_or_traversal() -> anyhow::Result<()> {
    use std::os::unix::fs::symlink;
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("backups");
    let store = Local::new(&dir);
    let item = store.create(STATE)?;
    let original = dir.join(&item.name);
    let alias = "jetclash-alias.zip";
    symlink(&original, dir.join(alias))?;
    symlink(&dir, tmp.path().join("link"))?;
    assert!(
        Local::new(&tmp.path().join("link/sub"))
            .create(STATE)
            .is_err()
    );
    assert!(store.import(&dir.join(alias)).is_err());
    assert!(store.export(&item.name, &dir.join(alias)).is_err());
    assert_eq!(store.list()?.len(), 1);
    for name in [
        alias,
        "../jetclash-a.zip",
        "jetclash-..\\a.zip",
        "jetclash-%2f.zip",
        "/a.zip",
        "foo.zip",
        "state.json",
    ] {
        assert!(store.delete(name).is_err());
        assert!(store.restore(name).is_err());
    }
    assert_eq!(store.restore(&item.name)?, STATE);
    Ok(())
}

#[test]
fn url_validation() {
    for url in [
        "http://example.com",
        "http://localhost.invalid/",
        "file:///path",
        "https://user:secret@example.com",
        "https://example.com/?token=secret",
        "https://example.com/#secret",
    ] {
        let Err(error) = WebDav::new(url, "user", "secret") else {
            panic!("accepted invalid URL")
        };
        assert!(!format!("{error:?}").contains("secret"));
    }
    assert!(WebDav::new("https://example.invalid/path", "user", "pass").is_ok());
}

#[test]
fn webdav_round_trip_and_redirect_refusal() -> anyhow::Result<()> {
    let server = TcpListener::bind("127.0.0.1:0")?;
    let base = format!("http://{}/dav", server.local_addr()?);
    let mock = thread::spawn(move || {
        let mut archive = Vec::new();
        let mut path = String::new();
        for action in ["PUT", "PROPFIND", "GET", "GET", "DELETE", "PUT", "GET"] {
            let (mut stream, _) = server.accept().unwrap();
            let mut reader = BufReader::new(&stream);
            let mut headers = String::new();
            while !headers.ends_with("\r\n\r\n") {
                assert!(reader.read_line(&mut headers).unwrap() > 0);
            }
            let mut request = headers.split_whitespace();
            assert_eq!(request.next(), Some(action));
            let target = request.next().unwrap();
            let lower = headers.to_ascii_lowercase();
            assert!(lower.contains("authorization: basic "));
            let len = lower
                .lines()
                .find_map(|s| s.strip_prefix("content-length: "))
                .unwrap_or("0")
                .parse::<usize>()
                .unwrap();
            let mut body = vec![0; len];
            reader.read_exact(&mut body).unwrap();
            let (status, response) = match action {
                "PUT" => {
                    assert!(target.starts_with("/dav/jetclash-"));
                    assert!(lower.contains("if-none-match: *"));
                    path = target.to_owned();
                    archive = body;
                    ("201 Created", Vec::new())
                }
                "PROPFIND" => {
                    assert_eq!(target, "/dav/");
                    assert!(lower.contains("depth: 1"));
                    let mut xml = String::from("<multistatus xmlns='DAV:'>");
                    for href in [
                        &path,
                        "/dav/%2e%2e/dav/jetclash-a.zip",
                        "https://other.invalid/dav/jetclash-b.zip",
                        "/dav/jetclash-a%2fb.zip",
                    ] {
                        xml.push_str(&format!("<response><href>{href}</href><propstat><prop><getcontentlength>{}</getcontentlength><getlastmodified>Sun, 06 Nov 1994 08:49:37 GMT</getlastmodified></prop><status>HTTP/1.1 200 OK</status></propstat></response>",archive.len()));
                    }
                    xml.push_str("</multistatus>");
                    ("207 Multi-Status", xml.into_bytes())
                }
                "DELETE" => {
                    assert_eq!(target, path);
                    ("204 No Content", Vec::new())
                }
                _ if target.ends_with("redirect.zip") => (
                    "307 Temporary Redirect\r\nLocation: /secret",
                    b"secret".to_vec(),
                ),
                _ => {
                    assert_eq!(target, path);
                    ("200 OK", archive.clone())
                }
            };
            write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                response.len()
            )
            .unwrap();
            stream.write_all(&response).unwrap();
        }
    });
    let store = WebDav::new(&base, "user", "secret")?;
    let item = store.create(STATE)?;
    let list = store.list()?;
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].name, item.name);
    assert_eq!(list[0].size, item.size);
    assert!(list[0].modified.is_some());
    assert_eq!(store.restore(&item.name)?, STATE);
    let tmp = tempfile::tempdir()?;
    let out = tmp.path().join("out.zip");
    store.export(&item.name, &out)?;
    store.delete(&item.name)?;
    store.import(&out)?;
    let error = store.restore("jetclash-redirect.zip").unwrap_err();
    assert_eq!(format!("{error:?}"), "WebDAV HTTP 307");
    mock.join().unwrap();
    Ok(())
}
