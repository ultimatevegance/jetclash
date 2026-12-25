//! Private macOS smoke test. Pipe a single HTTPS URL or `--yaml` on stdin. No URL, node
//! address, profile text, or child output is printed. Never launch a proxy.
//! Use `--refresh` to also exercise a second download and an in-memory refresh.

#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("This check requires the macOS network sandbox.");
    std::process::exit(2);
}

#[cfg(target_os = "macos")]
fn main() -> std::process::ExitCode {
    // A parser panic must not dump any provider-controlled input.
    std::panic::set_hook(Box::new(|_| eprintln!("Subscription smoke test aborted")));
    match isolated::run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(stage) => {
            eprintln!("Subscription smoke test failed: {stage}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(target_os = "macos")]
mod isolated {
    use jetclash::{
        data::{MAX_PROFILE, Profile, State, now},
        runtime::{
            config::{self, Endpoints},
            import::{self, Import, Input},
        },
    };
    use jetclash_subscription::TransferError;
    use std::{
        fs,
        io::{self, IsTerminal, Read, Write},
        path::{Path, PathBuf},
        process::{Command, Stdio},
        thread,
        time::{Duration, Instant},
    };

    type Check<T> = Result<T, &'static str>;

    const POLICY: &str = r#"(version 1)
        (allow default)
        (deny network*)
        (deny file-write*)
        (deny process-fork)
        (deny file-read* (subpath "/Users"))
        (allow file-read* (literal (param "ENGINE")))"#;

    fn input(local: bool) -> Check<String> {
        if io::stdin().is_terminal() {
            return Err("use a private pipe for stdin");
        }
        let mut raw = String::new();
        let limit = if local { MAX_PROFILE } else { 65_537 };
        io::stdin()
            .take(limit + 1)
            .read_to_string(&mut raw)
            .map_err(|_| "stdin")?;
        if raw.is_empty() || raw.len() as u64 > limit {
            return Err("empty or oversized input");
        }
        if local {
            return Ok(raw);
        }
        let link = raw.trim();
        if !jetclash_subscription::valid_web_page(link) || !link.starts_with("https://") {
            return Err("expected one HTTPS subscription URL");
        }
        Ok(link.to_owned())
    }

    fn download_error(error: anyhow::Error) -> &'static str {
        match error.downcast_ref::<TransferError>() {
            Some(TransferError::Status(status)) => {
                eprintln!("Subscription HTTP status: {status}");
                "provider response"
            }
            Some(TransferError::Timeout) => "direct connection timed out",
            Some(TransferError::Request) => "direct connection or TLS",
            Some(TransferError::Body) => "response body",
            None => match error.to_string().as_str() {
                "unsafe subscription redirect" | "invalid redirect" => "redirect policy",
                "invalid subscription YAML" => "invalid YAML",
                "missing proxies or proxy-providers" => "no proxy list",
                "unsupported subscription encoding" => "unsupported content encoding",
                _ => "subscription parsing or validation",
            },
        }
    }

    struct Validator {
        home: tempfile::TempDir,
        engine: PathBuf,
    }

    impl Validator {
        fn new() -> io::Result<Self> {
            let home = tempfile::tempdir()?;
            let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("engines");
            for file in ["Country.mmdb", "geoip.dat", "geosite.dat"] {
                fs::copy(source.join(file), home.path().join(file))?;
            }
            Ok(Self {
                home,
                engine: source.join("mihomo").canonicalize()?,
            })
        }

        fn validate(&self, document: &str) -> io::Result<bool> {
            // `-t -f -` reads bytes from a pipe and exits before starting
            // listeners, providers or health checks. No config file is created.
            let dir = self.home.path();
            let mut child = Command::new("/usr/bin/sandbox-exec")
                .args(["-p", POLICY, "-D"])
                .arg(format!("ENGINE={}", self.engine.display()))
                .arg(&self.engine)
                .args(["-t", "-f", "-", "-d"])
                .arg(dir)
                .env_clear()
                .env("HOME", dir)
                .env("TMPDIR", dir)
                .current_dir(dir)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?;
            let mut pipe = child.stdin.take().expect("piped stdin");
            thread::scope(|scope| {
                let writer = scope.spawn(move || pipe.write_all(document.as_bytes()));
                let start = Instant::now();
                loop {
                    match child.try_wait() {
                        Ok(Some(status)) => {
                            return Ok(status.success() && writer.join().is_ok_and(|r| r.is_ok()));
                        }
                        Ok(None) if start.elapsed() < Duration::from_secs(15) => {
                            thread::sleep(Duration::from_millis(20));
                        }
                        result => {
                            let _ = child.kill();
                            child.wait()?;
                            result?;
                            return Err(io::ErrorKind::TimedOut.into());
                        }
                    }
                }
            })
        }
    }

    fn check(profile: &Profile, validator: &Validator) -> Check<()> {
        if profile.source.as_ref().is_some_and(|source| {
            source.use_proxy || source.system_proxy || !source.trusted_redirect_hosts.is_empty()
        }) {
            return Err("unexpected network route");
        }
        let mut state = State::default();
        state.preferences.start_core = false;
        state.profiles.push(profile.clone());
        let data = state.encode().map_err(|_| "state encoding")?;
        let state = State::decode(&data).map_err(|_| "state decoding")?;
        let saved = state.profile(profile.id).map_err(|_| "profile missing")?;
        if saved.source != profile.source || saved.yaml != profile.yaml || state.active == saved.id
        {
            return Err("in-memory profile round trip");
        }
        let config = config::compile(
            &state,
            saved,
            &Endpoints {
                mixed: 0,
                controller: 0,
                secret: uuid::Uuid::new_v4().simple().to_string(),
            },
        )
        .map_err(|_| "configuration compilation")?;
        if config["allow-lan"] != false
            || config["tun"]["enable"] != false
            || config["mixed-port"] != 0
            || config["external-controller"] != "127.0.0.1:0"
        {
            return Err("unexpected listener settings");
        }
        let proxies = config["proxies"].as_array().map_or(&[][..], Vec::as_slice);
        let ss = proxies.iter().filter(|p| p["type"] == "ss").count();
        let groups = config["proxy-groups"].as_array().map_or(0, Vec::len);
        let rules = config["rules"].as_array().map_or(0, Vec::len);
        let providers = config["proxy-providers"].as_object().map_or(0, |p| p.len());
        println!(
            "proxies={} ss={ss} providers={providers} groups={groups} rules={rules}",
            proxies.len()
        );
        if let Some(source) = &profile.source {
            let quota = source.usage.as_ref().is_some_and(|u| u.total > 0);
            let expiry = match source.usage.as_ref().and_then(|u| u.expire) {
                None | Some(0) => "unavailable",
                Some(at) if at <= now() => "expired",
                Some(_) => "present",
            };
            println!(
                "usage={} quota={quota} expiry={expiry} refresh_minutes={} refresh_recorded={}",
                source.usage.is_some(),
                source.interval,
                profile.last_refresh().is_some()
            );
        }
        if proxies.is_empty() && providers == 0 {
            return Err("no usable nodes or providers");
        }
        let yaml = config::yaml(&config).map_err(|_| "configuration serialization")?;
        if !validator
            .validate(&yaml)
            .map_err(|_| "validator unavailable or timed out")?
        {
            return Err("Mihomo rejected the configuration in the offline sandbox");
        }
        Ok(())
    }

    pub(super) fn run() -> Check<()> {
        let (local, refresh) = match std::env::args_os().nth(1) {
            Some(arg) if arg == "--refresh" && std::env::args_os().len() == 2 => (false, true),
            Some(arg) if arg == "--yaml" && std::env::args_os().len() == 2 => (true, false),
            Some(_) => return Err("expected --yaml or --refresh; use stdin for the input"),
            None => (false, false),
        };
        let raw = input(local)?;
        let validator = Validator::new().map_err(|_| "temporary validator setup")?;
        if !validator.validate(jetclash::data::STARTER).unwrap_or(false) {
            return Err("sandbox preflight");
        }
        let start = Instant::now();
        let mut profile = if local {
            // Same path as the file picker. Even a body containing just a URL
            // must never be dispatched to the remote downloader.
            import::local("Offline".into(), &raw).map_err(|_| "local file parsing")?
        } else {
            let mut request = Import::new(Input::Text(raw));
            request.activate = false;
            request.run(None).map_err(download_error)?
        };
        if profile.source.is_some() == local {
            return Err("unexpected source type");
        }
        check(&profile, &validator)?;
        println!(
            "Import and offline validation passed ({} ms)",
            start.elapsed().as_millis()
        );
        if refresh {
            let start = Instant::now();
            let previous = profile.clone();
            let source = previous.source.as_ref().ok_or("missing source")?;
            let data = import::download(source, None).map_err(download_error)?;
            import::refresh(&mut profile, &previous, data).map_err(|_| "refresh")?;
            check(&profile, &validator)?;
            println!(
                "Refresh and offline validation passed ({} ms)",
                start.elapsed().as_millis()
            );
        }
        validator
            .home
            .close()
            .map_err(|_| "temporary directory cleanup")
    }
}
