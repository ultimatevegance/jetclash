use crate::{PACKAGED_ENGINE, ipc};
use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;
use std::{
    net::SocketAddr,
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
};

const GEO: &[&str] = &[
    "Country.mmdb",
    "geoip.dat",
    "geosite.dat",
    "geoip.metadb",
    "GeoSite.dat",
];

fn destination(raw: &str) -> Result<String> {
    ensure!(!raw.contains(['\\', ':', '\0']), "Invalid provider path");
    let mut path = PathBuf::new();
    for component in Path::new(raw).components() {
        match component {
            Component::CurDir => (),
            Component::Normal(name) if !name.as_encoded_bytes().starts_with(b".") => {
                path.push(name)
            }
            _ => bail!("Provider path must stay within the runtime directory"),
        }
    }
    let first = path
        .iter()
        .next()
        .and_then(|s| s.to_str())
        .context("Empty provider path")?;
    ensure!(
        !GEO.iter()
            .chain(["config.yaml", "cache.db"].iter())
            .any(|s| first.eq_ignore_ascii_case(s)),
        "Reserved provider path"
    );
    Ok(path.to_str().context("Invalid provider path")?.into())
}

fn local(root: &Path, destination: String) -> Result<ipc::RuntimeAsset> {
    let path = root.join(&destination);
    // Reject intermediate links before looking up a provider through them.
    let mut parent = root.to_owned();
    for name in Path::new(&destination)
        .parent()
        .context("Missing asset parent")?
    {
        parent.push(name);
        let dir = parent
            .symlink_metadata()
            .context("Missing asset directory")?;
        ensure!(
            dir.is_dir()
                && dir.uid() == rustix::process::geteuid().as_raw()
                && dir.mode() & 0o022 == 0,
            "Unsafe asset directory"
        );
    }
    let file = path.symlink_metadata().context("Missing runtime asset")?;
    ensure!(
        file.is_file()
            && file.uid() == rustix::process::geteuid().as_raw()
            && file.mode() & 0o022 == 0
            && file.nlink() == 1
            && path.canonicalize()? == path,
        "Unsafe runtime asset"
    );
    Ok(ipc::RuntimeAsset {
        source: path.to_str().context("Invalid asset path")?.into(),
        destination,
    })
}

pub(super) fn build(root: &Path, yaml: &str) -> Result<ipc::RuntimeBundle> {
    let mut config: Value = serde_saphyr::from_str(yaml)
        .map_err(|_| anyhow::anyhow!("Invalid compiled runtime YAML"))?;
    let map = config
        .as_object_mut()
        .context("Expected compiled runtime mapping")?;
    let controller = map
        .get("external-controller")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<SocketAddr>().ok());
    ensure!(
        controller.is_some_and(|addr| addr.ip().is_loopback() && addr.port() > 0)
            && map
                .get("secret")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty() && !s.contains(['\r', '\n'])),
        "Service mode requires a loopback controller and secret"
    );
    for (key, value) in map.iter() {
        let lower = key.to_ascii_lowercase();
        match lower.as_str() {
            "tun" if !value.is_null() => {
                let tun = value.as_object().context("Invalid TUN settings")?;
                ensure!(
                    !tun.keys()
                        .any(|k| k.eq_ignore_ascii_case("file-descriptor")),
                    "Service mode does not accept inherited TUN descriptors"
                );
            }
            "listeners" | "tunnels" => ensure!(
                value.is_null() || value.as_array().is_some_and(Vec::is_empty),
                "Additional service listeners are disabled"
            ),
            "ss-config" | "vmess-config" => ensure!(
                value.is_null() || value.as_str() == Some(""),
                "Additional service listeners are disabled"
            ),
            "iptables" | "tuic-server" if !value.is_null() => ensure!(
                value.as_object().is_some_and(|settings| settings
                    .iter()
                    .all(|(name, flag)| !name.eq_ignore_ascii_case("enable") || flag == false)),
                "Unsupported privileged network settings"
            ),
            _ => (),
        }
        if lower.starts_with("external-controller") || lower == "secret" {
            ensure!(
                matches!(
                    key.as_str(),
                    "external-controller" | "external-controller-cors" | "secret"
                ),
                "Unexpected controller override"
            );
        }
    }
    let mut assets: Vec<ipc::RuntimeAsset> = Vec::new();
    let mut remote: Vec<ipc::RemoteProvider> = Vec::new();
    for section in ["proxy-providers", "rule-providers"] {
        let Some(providers) = map.get_mut(section) else {
            continue;
        };
        for provider in providers
            .as_object_mut()
            .context("Invalid providers")?
            .values_mut()
        {
            let entry = provider.as_object_mut().context("Invalid provider")?;
            let kind = entry
                .get("type")
                .and_then(Value::as_str)
                .context("Missing provider type")?;
            let Some(raw) = entry.get("path") else {
                ensure!(
                    matches!(kind, "http" | "inline"),
                    "Missing local provider path"
                );
                continue;
            };
            let dest = destination(raw.as_str().context("Invalid provider path")?)?;
            let previous_file = assets
                .iter()
                .find(|a| a.destination.eq_ignore_ascii_case(&dest));
            let previous_url = remote
                .iter()
                .find(|a| a.destination.eq_ignore_ascii_case(&dest));
            match kind {
                "http" => {
                    let url = entry
                        .get("url")
                        .and_then(Value::as_str)
                        .filter(|s| s.starts_with("https://") || s.starts_with("http://"))
                        .context("Expected HTTP provider URL")?;
                    ensure!(previous_file.is_none(), "Provider path collision");
                    if let Some(old) = previous_url {
                        ensure!(
                            old.destination == dest && old.url == url,
                            "Conflicting remote providers"
                        );
                    } else {
                        remote.push(ipc::RemoteProvider {
                            destination: dest.clone(),
                            url: url.into(),
                        });
                    }
                }
                "file" => {
                    ensure!(previous_url.is_none(), "Provider path collision");
                    if let Some(old) = previous_file {
                        ensure!(old.destination == dest, "Conflicting local providers");
                    } else {
                        assets.push(local(root, dest.clone())?);
                    }
                }
                "inline" => {
                    entry.remove("path");
                    continue;
                }
                _ => bail!("Unsupported provider type"),
            }
            entry.insert("path".into(), Value::String(dest));
        }
    }
    for &name in GEO {
        match root.join(name).symlink_metadata() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
            Ok(_) => assets.push(local(root, name.into())?),
        }
    }
    Ok(ipc::RuntimeBundle {
        core_path: PACKAGED_ENGINE.into(),
        yaml: serde_json::to_string(&config)?,
        assets,
        remote_providers: remote,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{DirBuilderExt, symlink},
    };

    const BASE: &str = "external-controller: 127.0.0.1:9999\nsecret: synthetic-secret\n";

    #[test]
    fn bundle_preserves_controller_and_declares_local_and_remote_files() -> Result<()> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .canonicalize()?
            .join("target")
            .join(format!("service-fixture-{}", getrandom::u64()?));
        fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&root)?;
        fs::write(root.join("local.yaml"), "proxies: []")?;
        fs::write(root.join("Country.mmdb"), "fixture")?;
        let yaml = format!(
            "{BASE}proxy-providers:\n  a: {{type: file, path: ./local.yaml}}\nrule-providers:\n  b: {{type: http, path: ./rules/r.yaml, url: 'https://example.invalid/r'}}\n"
        );
        let bundle = build(&root, &yaml)?;
        let parsed: Value = serde_saphyr::from_str(&bundle.yaml)?;
        assert_eq!(parsed["external-controller"], "127.0.0.1:9999");
        assert_eq!(parsed["secret"], "synthetic-secret");
        assert_eq!(parsed["proxy-providers"]["a"]["path"], "local.yaml");
        assert_eq!(bundle.assets.len(), 2);
        assert_eq!(bundle.remote_providers[0].destination, "rules/r.yaml");
        assert!(build(&root, &yaml.replace("rules/r.yaml", "local.yaml")).is_err());
        symlink("local.yaml", root.join("link.yaml"))?;
        assert!(build(&root, &yaml.replace("local.yaml", "link.yaml")).is_err());
        symlink(".", root.join("alias"))?;
        assert!(build(&root, &yaml.replace("local.yaml", "alias/local.yaml")).is_err());
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn reject_privileged_overrides_without_blocking_ordinary_profiles() -> Result<()> {
        for field in [
            "tun: {file-descriptor: 3}",
            "Tun: {File-Descriptor: 0}",
            "listeners: [{type: mixed, port: 8080}]",
            "tunnels: ['tcp,127.0.0.1:8080,example.invalid:80,DIRECT']",
            "ss-config: test",
            "vmess-config: test",
            "tuic-server: {enable: true}",
            "iptables: {enable: true}",
        ] {
            assert!(build(Path::new("."), &format!("{BASE}{field}")).is_err());
        }
        let yaml = format!(
            "{BASE}tun: {{enable: true, stack: mixed, auto-route: true}}\nlisteners: []\ntunnels: []\niptables: {{enable: false}}\nproxies: []\nrules: ['MATCH,DIRECT']"
        );
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("absent-fixture");
        build(&root, &yaml)?;
        Ok(())
    }

    #[test]
    fn reject_ambiguous_controllers_and_unsafe_destinations() {
        for yaml in [
            BASE.replace("127.0.0.1", "0.0.0.0"),
            BASE.replace("synthetic-secret", "''"),
            format!("{BASE}external-controller-tls: ':443'\n"),
            format!("{BASE}Secret: overridden\n"),
            format!("{BASE}secret: duplicate\n"),
        ] {
            let error = build(Path::new("."), &yaml).unwrap_err();
            assert!(!error.to_string().contains("synthetic-secret"));
        }
        for raw in [
            "../a",
            "./",
            "/a",
            "a/../../b",
            "..\\a",
            "Config.yaml",
            ".runtime-manifest.json",
            "cache.db",
        ] {
            assert!(destination(raw).is_err());
        }
    }
}
