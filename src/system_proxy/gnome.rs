//! GIO via the distribution's system Python. Only a fixed script is passed
//! on the command line. All user data (including PAC tokens) travels on pipes.
//! Creating children *after* delay() makes them share the parent's pending
//! transaction. One apply publishes the entire change to dconf.

use super::{
    ProxyStatus,
    desktop::{Backend, Config, Platform, State},
};
use anyhow::{Context, Result, bail, ensure};
use std::{
    env,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

pub(super) struct Preferences;
const PYTHON: &str = "/usr/bin/python3";

pub(super) fn supported() -> bool {
    env::var("XDG_CURRENT_DESKTOP").is_ok_and(|names| {
        names.split(':').any(|name| {
            name.eq_ignore_ascii_case("gnome") || name.eq_ignore_ascii_case("gnome-classic")
        })
    }) && env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some_and(|s| !s.is_empty())
        && env::var("GSETTINGS_BACKEND").map_or(true, |s| s == "dconf")
        && Path::new(PYTHON).is_file()
}

// Separate, strictly read-only helper. Never serialize a PAC URL or any
// credential field. GNOME uses an empty auto URL for discovery.
const INSPECT: &str = r#"
import sys, json
try:
    from gi.repository import Gio
except ImportError:
    sys.exit(20)
schema = Gio.SettingsSchemaSource.get_default()
if not schema or not schema.lookup('org.gnome.system.proxy', True):
    sys.exit(21)
root = Gio.Settings.new('org.gnome.system.proxy')
mode = root.get_string('mode')
auto = mode == 'auto'
pac = auto and bool(root.get_string('autoconfig-url'))
servers = []
if mode == 'manual':
    for name in ('http', 'https', 'socks', 'ftp'):
        settings = root.get_child(name)
        port = settings.get_int('port')
        host = settings.get_string('host')
        if not host or not port:
            servers.append(None)
            continue
        if (name == 'http' and settings.get_boolean('use-authentication')) or len(host)>254 or any(c in host for c in '@/\\?#%'):
            host = ''
        servers.append([host, port])
if mode != root.get_string('mode') or mode not in ('none', 'manual', 'auto'):
    sys.exit(25)
print(json.dumps([mode == 'manual', pac, auto and not pac, servers]))
"#;

pub(super) fn inspect() -> Result<ProxyStatus> {
    // No request body is sent to this helper.
    let data = invoke(INSPECT, &[])?;
    type Inspection = (bool, bool, bool, Vec<Option<(String, u16)>>);
    let (manual, pac, auto_discovery, servers): Inspection = serde_json::from_slice(&data)
        .map_err(|_| anyhow::anyhow!("Invalid GNOME proxy inspection response"))?;
    let mut status = ProxyStatus {
        service: "GNOME".into(),
        manual,
        pac,
        auto_discovery,
        endpoints: Vec::new(),
    };
    if manual {
        for (name, value) in ["HTTP", "HTTPS", "SOCKS", "FTP"].into_iter().zip(servers) {
            if let Some((host, port)) = value {
                status.endpoint(name, Some((&host, port)));
            }
        }
    }
    Ok(status)
}

const SCRIPT: &str = r#"
import sys, json
try:
    from gi.repository import Gio, GLib
except ImportError:
    sys.exit(20)

req = json.load(sys.stdin.buffer)
pac = req['pac']
schema = Gio.SettingsSchemaSource.get_default()
if not schema or not schema.lookup('org.gnome.system.proxy', True):
    sys.exit(21)
names = ('http', 'https', 'socks')

def current(root, applying):
    mode = root.get_string('mode')
    if pac:
        config = dict(kind='pac', url=root.get_string('autoconfig-url'))
    else:
        children = [root.get_child(n) for n in names]
        ftp = root.get_child('ftp')
        # Manual mode also activates any configured FTP proxy. Never
        # activate dormant FTP or HTTP authentication settings.
        if (children[0].get_boolean('use-authentication') or
                (ftp.get_string('host') and ftp.get_int('port'))):
            if applying:
                sys.exit(22)
            # Neither field is represented in the three-server snapshot.
            # Reject a switch to manual before clearing a local PAC, too.
            if mode in ('manual', 'auto'):
                mode = 'other'
        config = dict(kind='gnome',
                      servers=[[s.get_string('host'), s.get_int('port')] for s in children],
                      bypass=list(root.get_strv('ignore-hosts')),
                      same=root.get_boolean('use-same-proxy'))
    return dict(mode=mode, config=config)

def stage(settings, key, signature, value):
    new = GLib.Variant(signature, value)
    if settings.get_value(key).equal(new):
        return
    if not settings.is_writable(key) or not settings.set_value(key, new):
        sys.exit(23)

root = Gio.Settings.new('org.gnome.system.proxy')
if 'desired' not in req:
    state = current(root, False)
    encoded = json.dumps(state, ensure_ascii=True)
    if len(encoded) > 131072:
        sys.exit(24)
    print(encoded)
else:
    desired = req['desired']
    applying = desired['mode'] != 'none'
    if current(root, applying) != req['expected']:
        sys.exit(25)
    root.delay()
    config = desired['config']
    if pac:
        stage(root, 'autoconfig-url', 's', config['url'])
    else:
        for name, pair in zip(names, config['servers']):
            child = root.get_child(name)
            stage(child, 'host', 's', pair[0])
            stage(child, 'port', 'i', pair[1])
        stage(root, 'ignore-hosts', 'as', config['bypass'])
        stage(root, 'use-same-proxy', 'b', config['same'])
    stage(root, 'mode', 's', desired['mode'])
    if current(Gio.Settings.new('org.gnome.system.proxy'), applying) != req['expected']:
        sys.exit(25)
    root.apply()
    Gio.Settings.sync()
"#;

fn run(request: serde_json::Value) -> Result<Vec<u8>> {
    invoke(SCRIPT, &serde_json::to_vec(&request)?)
}

fn invoke(script: &'static str, input: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        supported(),
        "GNOME desktop, session bus and system Python required"
    );
    let mut child = Command::new(PYTHON)
        .args(["-I", "-B", "-c", script])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("Start GNOME proxy helper")?;
    let written = child
        .stdin
        .take()
        .context("Missing GNOME helper input")?
        .write_all(input);
    let result = child.wait_with_output()?;
    // Never echo external output or Python errors: these can contain URLs.
    match result.status.code() {
        Some(0) => {
            written?;
            Ok(result.stdout)
        }
        Some(20) => bail!("Install the system Python GObject bindings for GIO"),
        Some(21) => bail!("GNOME desktop proxy schema unavailable"),
        Some(22) => bail!("GNOME HTTP authentication or FTP proxy configured"),
        Some(23) => bail!("GNOME proxy settings are locked"),
        Some(24) => bail!("Oversized GNOME proxy settings"),
        Some(25) => bail!("GNOME proxy changed during update"),
        _ => bail!("GNOME proxy helper failed"),
    }
}

impl Backend for Preferences {
    fn platform(&self) -> Platform {
        Platform::Gnome
    }

    fn read(&self, pac: bool) -> Result<State> {
        let data = run(serde_json::json!({ "pac": pac }))?;
        serde_json::from_slice(&data).map_err(|_| anyhow::anyhow!("Invalid GNOME proxy response"))
    }

    fn replace(&self, expected: &State, desired: &State) -> Result<()> {
        if expected != desired {
            run(serde_json::json!({
                "pac": matches!(desired.config, Config::Pac { .. }),
                "expected": expected,
                "desired": desired,
            }))?;
        }
        Ok(())
    }
}
