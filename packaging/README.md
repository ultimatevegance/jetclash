# JetClash desktop builds

Run from the repository root on the target OS and CPU with Python 3.11+,
Rust/Cargo 1.100+, the project's native build dependencies and `assets/mark.svg`.

**macOS (Apple Silicon or Intel)** — Use native arm64 or x86_64 Python and Rust,
Xcode with Metal, and the system signing and icon tools. Before the first
test or build, run:

```sh
python3 scripts/ci-native.py mac-headers
```

This runs `cargo fetch --locked` for the detected host and creates a `gpui`
symlink beside `gpui-0.3.0` in Cargo's registry source cache so Metal can
find the shader headers. It reuses a matching link and stops on a conflict.
Repeat after clearing or changing the Cargo cache. No CI variables are needed.

**All platforms:**

```sh
python3 scripts/prepare-engines.py
python3 scripts/prepare-engines.py --verify
python3 scripts/package-jetclash.py
```

On Windows, `py -3` can replace `python3`. For a faster local debug package:

```sh
python3 scripts/package-jetclash.py --debug
```

Both profiles publish to **the same output names**. The script invokes
`cargo build --locked --release --bin jetclash` (omits `--release` for
debug), reads Cargo's JSON artifact report, and rejects `ui-driver`. Keep
Cargo's standard `target/release/jetclash` or `target/debug/jetclash` path
(`.exe` on Windows). A stale executable alone cannot satisfy this check.
Packaging requires a prepared engine; it never downloads one. The
[engine preparation guide](../engines/README.md) covers the pins, target
triples and cache. The preparation and release checks require the same
DB-IP derived GeoIP snapshot and pinned GeoSite data on every builder.

## Outputs

`<version>` is the package version from `Cargo.toml` without the leading `v`.
Only the five application downloads include the version. The installed paths,
ZIP roots and `JetClash-engine-sources.tar.gz` keep their original names.
The table lists the official ZIPs starting with v1.0.4. Extract the complete
top-level directory, retaining Unix executable modes.

| Host | Directory | Archive |
| --- | --- | --- |
| macOS (Apple Silicon) | `dist/JetClash.app` | `dist/JetClash-v<version>-macos-arm64.zip` |
| macOS (Intel, x86-64-v2) | `dist/JetClash.app` | `dist/JetClash-v<version>-macos-x86_64.zip` |
| Linux x86_64 | `dist/JetClash-linux-x86_64/` | `dist/JetClash-v<version>-linux-x86_64.zip` |
| Windows x64 | `dist/JetClash-windows-x86_64/` | `dist/JetClash-v<version>-windows-x86_64.zip` |

macOS places `jetclash`, `mihomo` and `jetclash-service` in `Contents/MacOS`.
The default build embeds the fixed local job definition in the binaries.
Only the Developer ID build ships a manifest in `Contents/Library/LaunchDaemons`.
`Contents/Resources/engines` holds `Country.mmdb`, `geoip.dat`, `geosite.dat`,
`MIHOMO-LICENSE` and `META-RULES-DAT-LICENSE`. On Windows and Linux,
`engines/` next to the main executable contains these files and Mihomo.
Native system libraries remain prerequisites. Windows includes
`jetclash-service.exe` next to `jetclash.exe`. Build the service first:
the desktop embeds the SHA-256 of the exact service executable. Changing the
helper, including its signature, requires rebuilding and rechecking the desktop.
Native packaging ignores `GPUI_SHADERS_DIR` and builds with the Windows SDK.
Set `GPUI_FXC_PATH` if the compiler is outside the normal SDK path. The build
checks all 16 Direct3D shader objects from this Cargo invocation, including
their shader model and exact bytes in the desktop executable. Verify actual
rendering in an interactive Windows session separately.
For TUN, install the complete verified directory as `%ProgramFiles%\JetClash`
with administrator ownership and standard users limited to read and execute.
Start the desktop without elevation. Installing the service requires UAC
approval. The [acceptance checklist](TUN.md) covers system integration.
The Linux ZIP cannot request privileged setup. On a native Linux amd64
builder, `python3 scripts/package-deb.py` creates the separate system package
`dist/JetClash-v<version>-linux-amd64.deb`. Check it with `python3 scripts/package-deb.py
--verify`. Package installation leaves the TUN grant empty.

The app license and notices are at `Contents/Resources` on macOS or the
portable directory root elsewhere. Root and asset license/notice text files,
including `assets/phosphor/LICENSE` when provided, retain their relative
paths. Before public redistribution, review dependency and data attribution
requirements and supply corresponding source under the applicable licenses.

Staging occurs in a temporary directory under `dist/`. The script checks the
six staged engine files against the offline verifier before signing and
validates the ZIP CRCs before publishing. ZIP entries use sorted paths,
fixed dates and normalized modes. Identical ZIP bytes require identical
input bytes, compressor and toolchain; timestamped signatures vary.

## Windows Setup

For the Windows x64 release build, install Inno Setup 6.7 in its default
location. Run these commands after creating the native ZIP.

```powershell
python -I scripts/package-windows.py --cache-dir .cache/upstream
```

The compiler takes an allowlist of files from the verified ZIP. It uses
the JetClash icon and English and Simplified Chinese messages. The first
build caches the [Chinese translation from Inno Setup 6.7.1](https://github.com/jrsoftware/issrc/blob/cfdf48923178df4b4f040e038b423aa555a61ffc/Files/Languages/Unofficial/ChineseSimplified.isl)
by SHA-256. The installer itself works offline. Remove a previous local
build from the output path before rebuilding. The result is
`dist/JetClash-v<version>-windows-x86_64-setup.exe`.

- Setup needs administrator approval for `%ProgramFiles%\JetClash` and a
  Start menu entry. The public desktop shortcut is opt-in. Open JetClash
  from Start as a regular user. The x64 Visual C++ v14 runtime is required.
- Setup leaves the TUN service and system proxy alone. Exit JetClash from
  the tray before upgrading. For an installed copy, run the new EXE to
  update or the same version to repair it. In-app Windows downloads still
  deliver the verified ZIP. Keep portable data in the original ZIP folder.
- Setup refuses custom paths, existing unmanaged folders, portable markers,
  redirected package paths and downgrades. If an old manual installation
  already occupies this folder, use that application to remove its TUN
  service, exit it and back it up before moving the folder aside.
- To remove the application, first uninstall any TUN service under
  **Settings → Network**, then use Windows **Installed apps**.
  The uninstaller leaves user profiles, settings and unrelated files intact.
- Manual CI scope `installer` wraps two digest-pinned public ZIPs and checks
  upgrade, repair, removal, shortcuts, file permissions and offline startup
  on a disposable Windows VM. The downloadable build is a test artifact.
  No release credentials or Authenticode certificate are used. The normal
  packaging job separately checks the EXE made from the new native ZIP.

## Application icons

`assets/mark.svg` is the rounded midnight blue FlyCat artwork. The Linux
desktop entry uses the scalable SVG. The README and website use PNG renders
in `docs/jetclash.png` and `site/assets/jetclash.png`. Tray symbols have
separate small-size artwork in `assets/tray*`.

Windows MSVC builds link the seven sizes in `packaging/JetClash.ico` into
`jetclash.exe` through `build.rs`. To regenerate the ICO, run
`python3 scripts/windows-icon.py` with resvg 0.51.0, then use `--check` to
compare the file with fresh renders. `scripts/verify-package.py` checks the
linked resources against the ICO for each Windows package. To run that check
alone, use `python3 scripts/windows-icon.py --exe path/to/jetclash.exe`.
It reads the embedded resources without running the app or using resvg.

### macOS icon

The macOS build copies `packaging/JetClash.icns` offline. Packaging checks
a combined SHA-256 digest of `assets/mark.svg` and the icon. Verification
compares the bundled bytes and uses `iconutil` to unpack all ten variants
(16, 32, 128, 256 and 512 points at 1× and 2×).

Only maintainers changing the artwork need `rsvg-convert` from `librsvg`.
On macOS, regenerate the icon with its Dock margins using:

```sh
python3 scripts/package-jetclash.py --regenerate-icon
```

Review the icon and replace the `ICON_SHA256` line in `scripts/package-jetclash.py`
with the printed line. Include the updated icon and digest with the SVG change.

## macOS signing and integration

The default package needs no paid certificate. The script signs the verified
Mihomo, service and application in that order with ad-hoc signatures,
Hardened Runtime and no timestamp. Both consumers embed the upstream and
packaged Mihomo digests. The desktop also pins the final service SHA-256.
Signing again changes the approved identity. Rebuild the full package
whenever nested code changes.

For TUN, install the trusted app at `/Applications/JetClash.app` on macOS
13 or later. System authorization installs a separate, root-owned service,
core and geographic data. The grant covers the active user and this build
only. An update requires **Repair service** and renewed approval. The app
checks the system's background permission and verifies both XPC peers.
Direct `cargo build` does not opt in to this installation method.

To select a Developer ID Application identity explicitly:

```sh
python3 scripts/package-jetclash.py --developer-id "$DEVELOPER_ID"
```

This option uses Keychain credentials and Apple's secure timestamp service.
It selects the separate `SMAppService` job, which requires notarization for
TUN registration and rejects a failed trust check. Follow the
[service packaging and acceptance checklist](TUN.md) for both distributions.

`Info.plist` declares `app.justus.JetClash`, URL schemes `jetclash`,
`clash-verge`, `clash` and alternate viewer support for `.yaml` and `.yml`.
Handler selection remains with macOS and the user. The script does not
register handlers, change preferences, install, launch, notarize or upload
the application.

## Offline package verification

After packaging, keep the output directory and its ZIP together. Run from
the same checkout on the target OS:

```sh
python3 scripts/verify-package.py
```

The verifier defaults to the native Python CPU. For official packages, use
`--arch arm64` on Apple Silicon and `--arch x86_64` on Intel Macs, Windows and Linux. Use
`--dist PATH` to check another output directory. The verifier reads the ZIP
without extracting it, compares entries, bytes and modes with the staged
files, and checks the layout, notices, licenses and complete Geo snapshot.
Linux and Windows also check the SVG, upstream Mihomo digest and the
ELF64 or PE32+ machine architecture of both JetClash and Mihomo. On Windows,
it also checks the service architecture and desktop's embedded service hash.

On macOS it checks the app, core and daemon architectures, the bundle metadata
against `Cargo.toml` and the packaging script, the launch manifest, ICNS
decoding, strict signatures and the embedded upstream and signed Mihomo hashes. A re-signed
core depends on the upstream verification performed before signing.
For the default candidate, run `python3 scripts/verify-package.py --release`
to check the local service policy with Security.framework. For a Developer ID
candidate, use `--release --developer-id "$DEVELOPER_ID"` to verify the stapled
ticket and Apple trust chain. The two checks reject each other's packages.
No packaged code is run during static verification.

For a trusted package, `python3 scripts/smoke-package.py` repeats the
static verification, extracts the ZIP into a fresh temporary directory,
and verifies the installed files again before launching that copy with
`--verify-install`. This offline check runs the native engine on random loopback
ports in a disposable directory. It checks the version, authentication,
reject-only rules, shutdown and cleanup. It does not open a GUI, contact
a subscription, start a service or change system routing.
Windows runs three consecutive rounds with a fresh home for each launch.
When extraction uses an 8.3 alias, each round covers both that alias
and the resolved path. The first failure stops the check and reports the verification
stage and any numeric OS error it can identify, or the exit status.
It discards raw child diagnostics.

### Native window and single-instance behavior

On a Mac with Metal and the corresponding architecture, sign in at the console as a standard
user. Use a trusted checkout with the locked Cargo dependencies cached. The
check refuses an installed JetClash app, service, launch plist or startup
script. Close other JetClash instances before testing.

```sh
python3 -I scripts/smoke-window.py --dist dist
```

To test a ZIP from a `candidate` run, check out that commit and use the
ZIP's SHA-256 from the trusted **assemble** job. The directory only needs
to contain the native `JetClash-v<version>-macos-arm64.zip` or `JetClash-v<version>-macos-x86_64.zip`.

```sh
python3 -I scripts/smoke-window.py --dist "$ARCHIVE_DIR" --zip-sha256 "$ZIP_SHA256"
```

The verifier extracts an allowlisted set of files, checks the local
signature policy and pins the external test process to the desktop and
service hashes. It launches a temporary copy under `sandbox-exec` with
loopback networking, a synthetic profile and a private writable directory.
It observes window metadata without capturing pixels or sending keystrokes.
The app starts hidden. A second launch must bring back the first window
and keep the proxy working. The check then forces the app to exit, waits for
the watchdog to remove the runtime configuration and release both ports,
reopens the same profile and quits normally. It verifies the saved window
size, single-instance lock, launch record, archive and network baseline.

The manual `window` job runs the Windows version on a fresh Server 2025
VM. First it checks failed startup and cleanup on a noninteractive window
station. GPUI needs a visible station to create a window, so the second
test uses a private desktop on the console's existing `WinSta0`. It checks
that this desktop does not receive input, leaves station permissions alone
and never switches the input desktop. Both launches run at medium integrity.
The test identifies the window by process, title and client size, hides it
and requests a normal close through Win32. Both platforms use the
packaged GPUI executable with ordinary Mihomo. They leave TUN off and
do not verify visual appearance, real administrator dialogs or a physical
network connection.

If GPUI rejects the first window, JetClash runs its shutdown hooks and
preserves the previous window size. An exit status of `20` indicates a
window creation failure. Where GPUI identifies the failing stage, `21`
indicates display selection, `22` the DirectX renderer, `23` DirectComposition,
`24` Direct Manipulation, `25` a headless session and `26` drag-and-drop
initialization. The application reports a fixed category
without exposing the underlying platform error or user data.

### Check TUN service status without opening the window

On macOS and Windows, run the installed desktop executable as the original
standard user. This command uses the same probe as **Settings → Network →
JetClash TUN service → Check**. It never opens the profile store, requests
administrator rights, installs software, starts a core or creates a lease.
On macOS the probe can wake an already approved daemon. **Ready** describes
the service only. It cannot confirm that a previous session was cleaned up.

```sh
/Applications/JetClash.app/Contents/MacOS/jetclash --tun-service-status
```

```powershell
$app = Join-Path $env:ProgramFiles 'JetClash\jetclash.exe'
(Start-Process $app -ArgumentList '--tun-service-status' -Wait -PassThru).ExitCode
```

The command writes one status to standard output when available. Exit codes:
`0 ready`, `10 not-installed`, `11 approval-required`, `12 needs-repair`,
`13 unsupported`, `14 untrusted`, `15 incompatible`, `16 relocate`, `17 busy`,
`18 cancelled`, `19 failed`. Code `1` indicates a command error or an unmet
wait condition. Append `--wait-for=ready` or `--wait-for=not-installed` to
observe setup or removal performed separately in the app. In this mode
only the requested state returns `0`. The command checks for up to a minute,
allowing the final OS query to finish.

## macOS installation image

```sh
python3 scripts/package-dmg.py
```

Use a trusted native build (`macos-15` for Apple Silicon or `macos-15-intel` for Intel). The command
takes the same options and runs the offline checks first. It creates a
compressed read-only image, runs `hdiutil verify` and mounts the image
read-only without opening Finder. It checks the `/Applications` link and
compares the mounted app with the ZIP. It copies the mounted app
to a separate temporary directory, detaches the image, then rechecks the
copy against the ZIP, verifies signatures and runs `--verify-install` there.
Only a successful check replaces the corresponding `dist/JetClash-v<version>-macos-<arch>.dmg`.
The check never writes to `/Applications`. No desktop session or
preference changes are required. The image itself is unsigned.

To install, open the DMG, drag `JetClash.app` onto `Applications`, then
eject the image. A local signature does not establish the publisher's identity.
Verify the source and expected SHA-256 before first launch. If macOS blocks
opening a trusted download, review **System Settings → Privacy & Security**
for an app-specific **Open Anyway** option. Leave Gatekeeper enabled.

Run the offline verification and image fixture tests with
`python3 packaging/test_verify_package.py`.

## Optional Developer ID distribution

Use a trusted checkout on a dedicated signing Mac of the target architecture running
macOS 14+. Prepare and verify the pinned engine, install Xcode, and provide
one matching Developer ID Application identity and an existing `notarytool`
Keychain profile. The first command below submits the signed app archive and
disk image to Apple. The second rechecks the final files without submitting
anything. Both run the isolated installation check on extracted copies.

```sh
python3 -I scripts/package-macos-release.py --developer-id "$DEVELOPER_ID" \
  --keychain-profile "$NOTARY_PROFILE"
python3 -I scripts/package-macos-release.py --developer-id "$DEVELOPER_ID" --verify-only
```

The release builder requires an accepted submission, staples the **app**,
rebuilds the ZIP and checks distribution policy with `syspolicy_check`. It
signs the DMG, submits it separately, staples the image and verifies its
primary signature with `spctl` before mounting it read-only. It checks the
mounted app against the final ZIP. The three outputs replace the previous
ones together after verification. Review the printed submission IDs on the
signing machine if Apple rejects a submission or processing times out.

## GitHub release approval

Pin each protected environment to the approved tag and require a reviewer.
`MACOS_DISTRIBUTION` in `scripts/release-assets.py` defaults to `local`.
Only an explicit source change to `developer-id` selects the signing job.
Missing or rejected credentials fail that build.

- `macos-signing` (Developer ID only): set the full `DEVELOPER_ID` variable and environment
  secrets `MACOS_CERTIFICATE_BASE64` (password-protected PKCS#12),
  `MACOS_CERTIFICATE_PASSWORD`, `NOTARY_KEY_BASE64` (Base64 of the App Store
  Connect team `.p8` file), `NOTARY_KEY_ID` and `NOTARY_ISSUER_ID`. Use
  single-line Base64. Keep all key material out of source control, workflow
  inputs and logs. The signing job runs after native checks on a clean hosted
  Mac, requires the tag commit to match `main`, uses a temporary signing
  Keychain and creates the notary key file only for each submission.
- `release-approval`: review the exact assembled artifacts, checksums and
  [system acceptance records](TUN.md) before allowing the publishing job.
  It needs no certificate or notary credentials.

Configure these protections before enabling a tag. Manual package checks,
including `assemble` and `candidate`, use local signatures and no signing credentials.

## Tests

```sh
python3 scripts/test_prepare_engines.py
python3 packaging/test_package.py
```

The packaging tests use dummy inputs and mock external processes, including
Cargo and signing. They exercise the bundle layout, metadata, signature
policy, verified staging, profile selection and deterministic ZIPs
without touching Keychain.

## App update signature

The candidate contains eight application downloads, the engine source archive and one
aggregate `SHA256SUMS.txt`. The approved tag messages pin the aggregate.
The protected publisher signs three exact subsets of its original lines.

- The numeric release carries Apple Silicon, Windows and Linux downloads plus
  the sources, preserving the exact inventory expected by v1.0.4–v1.0.7.
- The matching `-intel` tag carries the Intel DMG and ZIP and the same sources.
  Their filenames use the numeric version. On Intel, the updater reads the
  numeric stable feed and requests the matching companion only for an upgrade.
- The `-windows` companion carries the Setup EXE and the same sources.
  The primary Windows ZIP and Intel feeds retain their existing inventories.
  The first release with Setup must pass the three-inventory website check.
  v1.0.7 remains ZIP-only for Windows.

Each release has its own `SHA256SUMS.txt` and `SHA256SUMS.txt.sig`. The latter
is a raw 64-byte Ed25519 signature over these bytes in order.

1. ASCII `JetClash update v1` followed by one LF.
2. The exact ASCII release tag including `v` and any companion suffix, followed by one LF.
3. The original bytes of `SHA256SUMS.txt`, including its final LF.

Verify with the 32-byte public key in `crates/update-key.bin` from an
independently trusted checkout. Preserve the manifest's ordering, two spaces
between digest and filename, and LF endings. Verify the signature before
trusting a digest, then check the package against its exact filename.
The [updater](../crates/updates/src/app/download.rs) also checks the newer
tag, full inventory and native ZIP. This signature is separate from macOS
code signing. v1.0.7 uses local ad-hoc signing without Apple notarization.

## Release hold (maintainers)

Release `v0.0.1` was withdrawn. Do not recreate that tag or redistribute
its artifacts. Before approving a new release, verify helper installation,
administrator approval and denial, TUN routing and DNS, shutdown and crash
recovery, repair and removal in isolated test environments on the target OSes.

1. Review the new version and release notes. Run **Native CI and release**
   manually on the candidate branch. Choose `check` for native tests or
   `package` to also build, verify, smoke-test and hash each package on
   its runner. Neither mode uploads packages. `assemble` additionally retains
   CI artifacts for seven days. Manual runs cannot publish a release.

   Choose **`candidate`** to test the assembled files. The **assemble** job
   prints the SHA-256 of `SHA256SUMS.txt` and all nine asset hashes. Four
   fresh guests download that same artifact by ID. Each checks every file
   against the original manifest before and after its test. Each macOS
   guest also verifies its original DMG against the matching ZIP. Only the older
   installation used for upgrade testing is built again. The candidate
   remains unchanged. Check each guest's `PASS: tested assembled
   SHA256SUMS.txt` line against the **assemble** output. Record that run,
   commit, artifact ID and checksums for the interactive tests. If a later
   build changes any file, repeat the applicable checks on those bytes.

   On the exact candidate commit, use Python 3.12 and an authenticated
   GitHub CLI to fetch the reviewed files. Use the **assemble** job's
   artifact ID and the SHA-256 of `SHA256SUMS.txt` itself:

   ```sh
   python3 -I scripts/review-candidate.py --commit "$COMMIT" --run "$RUN_ID" \
     --artifact "$ARTIFACT_ID" --manifest-sha256 "$MANIFEST_SHA256"
   ```

   This reads GitHub metadata, checks the workflow, commit and all ten
   required jobs, and verifies the outer archive and every file. It writes
   a new `target/candidates/<artifact-id>/` directory without installing or
   executing the packages. A failed download leaves no partial release in
   that directory. Use it for the [Mac window test](#native-window-and-single-instance-behavior).
   A missing, expired or rerun candidate requires a fresh `candidate` run
   and new acceptance records.

   The individual [isolated VM checks](TUN.md) use existing administrator
   rights and publish no artifacts. For `service`, `adapter`, `resolver`,
   `desktop` and `takeover`, set **`service_candidate`** to
   `<run-id>:<artifact-id>:<sha256-of-SHA256SUMS.txt>` from the successful
   candidate on this commit. Each guest verifies the original assembly and
   uses its exact service, Mihomo and databases with a separate test client.
   Match the logged ZIP, service and core digests to that candidate. Leaving
   this input empty builds a new service for development tests. `takeover`
   still needs its own default-route approval.

   `service` tests upgrades and recovery with TUN off.
   `installed` extracts two verified release ZIPs built from one commit. A
   separate test process handles administration while the packaged desktop
   checks its service and runs the offline core check as a standard user.
   The second build uses the default release profile. The test verifies
   same-path upgrade, refusal of the old grant, repair, removal and a clean
   reinstall. It does not activate TUN or operate any authentication prompts.
   `window` runs the [Windows window check](#native-window-and-single-instance-behavior).
   `candidate` repeats `installed` on both Mac architectures and Windows
   x64, plus `window` on a separate Windows guest.
   `adapter`, `resolver` and `desktop` route only synthetic ranges. `resolver`
   also tests system DNS. Only `takeover` may replace VM default routes; it
   requires the independent `vm_default_route` checkbox. Leave that checkbox
   clear for every other scope. Check the restored network baseline on all three
   service guests. Record interactive approval, denial and final-package testing
   separately, including the exact commit and SHA-256 of each distribution.
2. After the release hold is lifted, review the final notes and pin the
   exact version in the workflow's tag filter and publisher `RELEASE_REF`.
   For local signing, run `candidate` on this final commit, check the
   resulting packages and complete the interactive tests **before tagging**.
   The candidate, the tag and the tip of `main` must all refer to that same
   commit. Create annotated tags for the numeric version and its `-intel` and `-windows` companions.
   Use the respective tag name in each heading and identical candidate fields.
   Use exactly this message, replacing the
   placeholders with the tested version, numeric IDs and lowercase digest:

   ```text
   JetClash <version-tag>

   Candidate-Run: <run-id>
   Candidate-Artifact: <artifact-id>
   Manifest-SHA256: <sha256-of-SHA256SUMS.txt>
   ```

   Push all three tags atomically. Only the numeric tag triggers CI and repeats native tests. The read-only **assemble** job
   retrieves the original artifact by ID and checks the pinned manifest.
   It copies the verified files into the tag run for `release-approval`.
   It cannot rebuild a missing local package. The optional Developer ID
   path builds and notarizes files on the tag and requires separate review
   of those final bytes. Leave release creation to the workflow: an
   existing release or draft for the tag stops publication.
3. Keep `JETCLASH_UPDATE_KEY` in the protected `release-approval` environment
   only (base64 of the Ed25519 PKCS#8 DER private key). Never include it in
   builds, artifacts or logs. After approval, the publisher checks the key
   against the tagged public key, signs and verifies all three manifests, then
   creates three drafts. It verifies all remote inventories before publishing
   both companions with `make_latest=false`, then the numeric tag with `make_latest=true`.
   Before creating the draft and again after the
   upload, it checks `main`, all three tags and, for local signing, the original
   candidate run and artifact. If any check fails, publication stops.
   Inspect any remaining draft before retrying. The publisher cannot resume
   an existing draft. Confirm that
   it belongs to the failed run, is still unpublished and contains no
   independent work. With the maintainer's approval, delete only that
   draft in GitHub Releases, keeping the tested tag, then rerun the failed
   publication job. Never delete or overwrite a public release as a retry.
4. Confirm the numeric release is latest with eight assets, the Intel
   companion has five and the Windows companion has four. Verify all
   [signatures](#app-update-signature), every digest and the identical
   source archive. Combining the three manifests
   in filename order with the shared source line once must recover the
   approved aggregate byte for byte. Check
   whether Pages is already running or deployed for this commit. A push before
   publication validates the site but skips deployment. If needed, run
   `gh workflow run pages.yml --ref main` once after publication, then verify
   the deployment and the live download links for each language.
