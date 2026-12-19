# Importing a legacy 2.5.3 backup

`migration::convert` builds a detached candidate from `jetclash_backup::VergeData`.
It only looks up files in the supplied map. It never follows paths, opens a URL,
executes a script, reads browser storage, or registers a shortcut.

## What to check in the preview

- **Profiles:** Local files and cached subscriptions keep their order, active
  selection when available, description, usage and selected nodes. Missing
  caches are skipped. Subscription URLs can contain tokens; handle the
  resulting state as sensitive data. Node authentication remains in the YAML.
- **Subscription requests:** `self_proxy` requires a running Mihomo and takes
  precedence over `with_proxy`. By itself `with_proxy` uses the manual system
  proxy at download time. PAC, automatic discovery or a missing required proxy
  prevent the request. With neither flag, downloads are direct. The timeout
  defaults to 20 seconds and is limited to 1–300 seconds. TLS verification stays on.
- **Subscription schedules:** All imports start with manual updates. When
  `allow_auto_update` is true or absent, a valid `update_interval` (1–525,600
  minutes) is remembered. In **Edit profile**, check **Resume paused automatic
  updates** and save to enable it. Changing the URL discards the saved interval.
- **Provider schedules:** Conversion pauses `proxy-providers` and `rule-providers`
  intervals (seconds) and turns off enabled health checks. In **Edit profile**,
  check **Resume provider updates and health checks for this profile** and save
  to restore valid settings through normal configuration validation. This is
  separate from subscription updates. Profile YAML and local Merge settings
  are restored in place. Shared Merge timers become profile-specific Merge
  overrides; explicit local zero or false takes precedence. Other profiles
  keep their current settings. Review these overrides before later replacing
  providers. Before resume, changing the subscription URL, replacing YAML
  (including a changed download), or editing either Merge document discards
  the pending settings for affected profiles. New downloads supply their own
  YAML. Duplicates do not inherit the resume option.
- **Enhancements:** Global Merge and Script are shared. Profile references
  select additional merge, script, rules, proxies and groups files. List edits
  accept `prepend`, `append` and `delete`; malformed edits are skipped with a
  warning. Review JavaScript before starting the core. Remote providers may
  download missing data on manual startup.
- **Chains:** A single unambiguous `dialer-proxy` path becomes an editable chain
  in entry-to-exit order. Detection accounts for node additions, deletions and
  local merge replacements. Branches, cycles, unresolved links, global merge
  replacements and custom scripts stay in their source documents without an
  overriding chain. Verge's interactive chain editor uses browser local storage,
  which its YAML backup does not include.
- **PAC:** Import keeps the template unchanged if it contains `FindProxyForURL`
  and is smaller than 1 MiB. Review it before enabling PAC.
  The PAC server replaces `%proxy_host%` with `127.0.0.1`. It uses the active
  mixed port for `%mixed-port%`, `%http-port%` and `%socks-port%`. Unknown
  placeholders stay unchanged.
- **Layout:** `/profile` maps to `profiles`, `/unlock` to diagnostics (`tests`),
  and `/` to `home`. Settings stays pinned. Sidebar collapse is separate from
  compact density. Home cards include proxy, profile, traffic and core
  status (`clashinfo`). Explicit `ip`, `test` and `systeminfo` choices
  control the Public IP, Sites and System information cards. Omitted
  diagnostic cards stay hidden. Showing a card never starts a check.
  Disabled hover navigation and a zero delay both map to `hover_delay = 0`.
- **Tray and shortcuts:** `menu_order` controls the sidebar. Tray clicks that
  toggle system proxy or TUN are dropped. Shortcut action IDs and chords are
  checked with the desktop parser, including `PLUS`. Rebind them manually:
  the current state has no inactive shortcut store.

System proxy, PAC activation, TUN, LAN sharing, extra listeners, startup
automation, background operation and scheduled actions stay off. JetClash keeps
the controller secret already configured on this computer. It skips controller
and WebDAV credentials, startup scripts and injected CSS from the source.

Run `cargo test --offline --lib migration` for the synthetic conversion tests.
