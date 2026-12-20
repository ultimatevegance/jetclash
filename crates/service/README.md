# JetClash exclusive service mode

Exclusive sessions on macOS and Linux are **experimental and unverified**.
No service distribution has been validated for JetClash. Use the local core
with TUN off. The macOS local core cannot enable TUN. Windows supports a
manual service protocol check only.

JetClash does not provision a service. This crate pins its IPC client to
v2.6.1 (`10edb52ec071520f14ce78654e401e4246127d75`). Keep the consuming
application's Cargo.lock aligned with this crate, including kode-bridge
`9dc3ee46` and sysproxy `d214eba9`. Cargo ignores a dependency's lockfile.

## Compatibility and manual diagnostics

The [v2.6.1 client](https://github.com/clash-verge-rev/clash-verge-service-ipc/blob/v2.6.1/src/lib.rs#L83-L92)
speaks protocol **epoch 2, revision 2**. It requires epoch 2, service revision
at least 1, and a service minimum client revision no higher than 2. Revision 1
lacks runtime staging. A higher service revision alone does not guarantee
compatibility: [IPC v2.8.2](https://github.com/clash-verge-rev/clash-verge-service-ipc/blob/v2.8.2/src/lib.rs#L62-L72)
advertises revision 6 with minimum client revision 5, so it is incompatible.
It also [uses an installer-approved executable copy](https://github.com/clash-verge-rev/clash-verge-service-ipc/blob/v2.8.2/src/core/runtime_generation/assets.rs#L422-L482).
The local engine pin does not verify such a copy. Do not relax either check.

Invoke `diagnose()` only for a user-requested check, never on startup or on
opening Settings. On Unix, a missing or unverified fixed engine installation
ends the check before IPC. Have an administrator verify the installation
against the packaging requirements below. Otherwise the check uses only the
version query. `UnverifiedEndpoint` means the endpoint failed verification
before dispatch. A missing endpoint or directory yields `Unavailable`, as
do transport failures and timeouts. None proves the service is absent.
A rejected or incomplete reply cannot establish a protocol mismatch.
Use the local core without TUN when service requirements are unmet.
Never automatically switch modes.

Display only the typed result and numeric protocol fields. Even a compatible
response leaves ownership, idle state, actual ability to start, TUN routing
and DNS unverified. The staging flag describes protocol support only.
Even a running core reporting `tun.enable: true` does not establish that
the OS routes traffic or DNS through the adapter.

## UI contract

1. Keep `status()` and `preflight()` user-requested as well. Reachability does not imply
   that the service is idle. The version probe sends no owner credentials.
2. Explain the experimental, unverified status and show `EXCLUSIVE_WARNING`
   each time the user chooses exclusive mode. Default to Cancel.
   Require a fresh, deliberate **Start exclusively** action. Discard
   the decision if the settings change or the user leaves the dialog. Disable
   repeated clicks while the operation is pending. The UI owns this check:
   the synchronous API cannot observe the dialog.
3. On approval, dispatch `Session::start_after_confirmation(Path::new(PACKAGED_ENGINE),
   dir, yaml)` once on a dedicated non-Tokio background thread. Never restore
   approval, auto-start, retry an ambiguous result, or restart on a profile
   change. A lost response can leave the service running without a usable
   local proof. A failed transition can leave the previous session stopped.
4. Retain the returned `Session` on the worker, including during startup
   verification. `observe()` distinguishes `Running { changed }`, `Recovering`
   and `Displaced`. Only displacement clears the proof. On a query failure,
   recovery or changed core, suspend control until the authenticated controller
   passes the plan checks and `confirm_core()` confirms the same process.
   Failed startup or uncertain rollback permits cleanup only for a confirmed
   core. If cleanup cannot be confirmed, retain the session for explicit stop.
   Liveness alone never releases this stop-only state.
   Never adopt a generation from status. Call `stop()` on explicit shutdown;
   Drop makes a best-effort proof-authenticated stop and can block. Service
   desired state can survive a client crash. No proof is written to disk.

Use this crate as the sole in-process IPC client: the official client has
process-wide configuration. The adapter sets one attempt to prevent POST replay.
Serialize operations and avoid logging requests, credentials, paths or runtime YAML.

## Unix preflight and in-place staging

`preflight(engine: &Path) -> Result<String>` checks the packaged engine and
its installation, the service socket and the compatible version response.
It sends only a version query, without owner credentials. It does not install,
prompt, start, stop, test TUN privileges or establish that the service is idle.
A compatible service can lack runtime staging.

`Session::stage(&self, yaml: &str) -> Result<Stage>` requires a retained
session with an observed running core. Keep the previous compiled YAML and asset sources available for
recovery. Preserve the existing authenticated loopback endpoint and secret
when compiling the next configuration. The adapter rechecks the engine and
private directory, gates staging on protocol support, builds the same bundle
as start, and sends the original generation and token to `stage_runtime`.
The service checks the proof under its lifecycle lock. The adapter requires
the active generation, running state, desired running flag and positive PID
before staging and before accepting a reply, including a stable PID, start
time and restart count.

- `Ok(Stage::Staged(config_path))`: the service staged the bundle. The path must match
  `service_paths().for_owner(identity).runtime_dir()/config.yaml` byte for
  byte. The service owns this private directory; the client never opens it.
  Recheck ownership before using the authenticated Mihomo controller to
  `PUT /configs` with that path. Verify live settings and ownership again
  before committing. The service lock does not span the controller call.
- `Ok(Stage::Unchanged(error))`: validation or status failed before dispatch.
  Do not restage or stop. Verify readiness again before resuming control.
- `Ok(Stage::Declined)`: compatible protocol without staging, or a clean `CoreNotRunning`
  or `CorePathChanged` decline with stable surrounding status. Leave the
  previous plan in place. No controller PUT or automatic restart.
- `Err`: after dispatch, uncertain ownership, service error, malformed
  reply or possible partial change. `RuntimeUnwritable` and `CoreRestarted`
  can follow cache deletion or asset copies, even before the atomic YAML
  replacement. Do not assume that the previous runtime is intact. The
  watchdog can load staged YAML after a crash. Recover only with confirmed
  ownership and the original proof: stage the previous bundle, reload its
  validated path and verify. Suspend controller operations if ownership or
  recovery cannot be established. Never retry an ambiguous request blindly,
  adopt another session or fall back to `start_clash`.

Both start and staging reject explicit TUN file descriptors, additional
listeners/tunnels, SS/VMess inbound configurations, enabled TUIC servers
and enabled automatic iptables setup. Local provider directories must be
owned by the caller, without symlinks or group/world write access. Keep
sources stable throughout staging; these checks do not sandbox subscriptions.

## Packaging

Ship only **Mihomo stable v1.19.35**, named exactly `mihomo`. These are
JetClash's fixed installation paths:

| Platform | `PACKAGED_ENGINE` |
| --- | --- |
| macOS arm64 / x86_64 | `/Applications/JetClash.app/Contents/MacOS/mihomo` |
| Linux arm64 / x86_64 | `/usr/lib/jetclash/mihomo` |

Extracting the Linux ZIP in a user directory does not satisfy this path
requirement. On macOS, moving the app to Applications alone does not
guarantee the required ownership and permissions.

Install via a trusted package, root-owned, mode 0755, with root-owned
ancestors and no symlinks or group/world write permissions (macOS permits
admin group write on `/Applications`). Trust the system administrator and
package installer to protect ACLs and prevent replacement during startup.
The adapter checks the extracted payload SHA-256 against the per-target
release pins before IPC. The [macOS packager](../../packaging/README.md)
verifies the original release before signing and embeds the verified
signed digest alongside the upstream pin at compile time. That build
accepts only its specific nested payload. Ordinary builds require the
unmodified upstream bytes. Re-signing, stripping or combining slices
after packaging invalidates the pin.

Pass an absolute, dedicated, non-symlink 0700 directory owned by the
non-root user, under JetClash's private application data. Upstream may
perform legacy ownership cleanup there. Keep it separate from personal
files and other applications. Stage private provider and geographic files
there. Pass trusted compiled YAML with relative provider paths, an explicit
loopback IP and port, and a fresh high-entropy `secret`. The adapter sends
JSON-compatible YAML and never supplies a system proxy request. The service
can still clear a previous proxy. Treat privileged configuration and
provider content as trusted; path and controller validation is not a sandbox.

Windows exposes only version diagnostics (`status()` and `diagnose()`).
A Windows session requires SID and protected
owner-token handling. Installation, repair and removal are outside this
adapter: the client API provides no such routes and JetClash has no verified
signed helper distribution here.

## Protocol evidence

In [IPC v2.6.1](https://github.com/clash-verge-rev/clash-verge-service-ipc/tree/v2.6.1/src/core):

- `auth.rs:137–184` checks Unix peer credentials and directory ownership.
  `structure.rs:237–245` keys Unix owners by UID. There is no separate
  JetClash identity or need to mimic another application's bundle identifier.
- `status.rs:15–24` hides other owners. `server.rs:60–89,688–740` implements
  exclusive replacement; `server.rs:1012–1023` verifies the session proof.
- `runtime_generation/assets.rs:487–531` checks install location on macOS,
  without imposing a special basename. `manager.rs:178–190` adds its own
  socket or pipe argument alongside the supplied config file.
- `legacy_cleanup.rs:7–47` describes automatic migration on owner activation.
- `server.rs:815–839`, `runtime_generation/assets.rs:225–291` and
  `runtime_generation/staging.rs:218–356` define the staging gate, stable
  owner runtime directory, write order and rejection cases.
