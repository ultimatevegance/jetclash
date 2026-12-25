# JetClash diagnostics

Adapted from [Clash Verge Rev 2.5.3](https://github.com/clash-verge-rev/clash-verge-rev/tree/85eb3931b9783ece4be2d6a4e0773c7807d61f2c)
(`crates/clash-verge-media-unlock`, `src/services/api.ts`, and
`src-tauri/src/feat/proxy.rs`). GPL-3.0-only.

Call network operations on a dedicated background thread outside Tokio, only
after a user action. `None` disables automatic proxy discovery; `Some(port)`
uses the HTTP proxy at `127.0.0.1:port` for all requests. Pass the active
mixed port. No API changes proxy settings.

These calls also accept `Route::Direct`, `Route::Mihomo(port)` and
`Route::System(&endpoints)`. For System, the caller must inspect manual OS
proxy settings and reject PAC/WPAD. The client requires one unambiguous HTTP
proxy endpoint for the destination scheme. It ignores bypass lists and
environment proxies. It never falls back to a direct connection.

- `services()` returns canonical names without network access. Use those exact
  names with `media_one(name, port)`; `media(port)` checks the full list.
  Per-service failures return a `Check` with status `error`. Invalid names and
  client setup failures return `Err`. Show `detail` alongside the status:
  some probes only infer availability from a region or a public page.
- `ip(port)` tries `IP_PROVIDERS` in order over HTTPS with same-origin redirects
  only (6 seconds per provider, 18 seconds total). The first valid response
  supplies all fields, including optional ASN and coordinates. Missing text is
  empty. Geolocation describes the observed exit address and is approximate.
- `latency(url, port, timeout_ms)`
  measures time to successful GET headers without following redirects.
- `system_info()` returns a shareable summary. Admin means effective root on
  Unix or enabled Administrators membership on Windows. `hostname()` and
  `interfaces()` are separate identifying lookups; keep them out of shared
  reports by default. Addresses are plain IP strings without subnet prefixes.
- `env_script(kind, port)` returns text for the clipboard. Supported `env_type`
  values are `bash`, `fish`, `nushell`, `cmd`, and `powershell`. Choose
  `powershell` on Windows or `bash` elsewhere if the setting is absent.
  The function rejects port zero and unknown keys. It never runs the script.
