# Profile enhancements

Adapted from [Clash Verge Rev 2.5.3](https://github.com/clash-verge-rev/clash-verge-rev/tree/85eb3931b9783ece4be2d6a4e0773c7807d61f2c/src-tauri/src/enhance)
by the Clash Verge Rev contributors, GPL-3.0-only. This crate is independent
of Tauri, GPUI, profile storage and the running core.

## Calling contract

Call `apply(input, profile_name, &global, &local)` on a worker. Use
`apply_with_options(input, profile_name, &global, &local, mihomo_builtins, app_dns)`
to change the default `true, false`. Provide the app's desired control-plane
fields in the input or set them after transformation. The input is **not**
sanitized: never treat control values from a subscription as trusted app
settings. The caller owns TUN and DNS generation, core validation, persistence,
rollback and reload. Only install a candidate after validation. Scripts can
read and transform the entire input, so keep app credentials out of it.

* `sequence.rs` ports `seq.rs` and `cleanup_proxy_groups`. Empty templates
  still materialize the three arrays. Rules, proxies, then groups run before
  manual overrides. New proxy names go at the front of just the first selector.
  A valid provider preserves dynamic names during cleanup.
* `lib.rs` ports `merge.rs`, top-level ASCII normalization from `field.rs`,
  both Mihomo builtin scripts, authority restoration and LAN binding from
  `mod.rs`. Merge recurses through objects; `prepend-rules` is a literal key.
  Order: global merge, global script, profile merge, profile script. App-owned
  fields are restored even if an override introduced a previously absent key.
* `script.rs` replaces Boa with embedded QuickJS. Each synchronous call gets a
  fresh runtime, no module loader or host bindings, 64 MiB engine heap,
  256 KiB JS stack limit, 5 s interrupt deadline, 1 MiB source and 10 MiB
  JSON input/output limits. Interrupts depend on engine checkpoints, so this
  is not an OS-level deadline or process sandbox. Keep `rquickjs` on its
  default allocator; custom allocator features may disable the heap limit.
  Frozen console methods serialize their first argument and discard it.
  Log accounting uses JS character units. No exception text reaches errors.
* `chain.rs` ports runtime dialer updates and lookup from `config/runtime.rs`
  and `cmd/runtime.rs`. `apply_proxy_chain(&mut config, &[String])` replaces
  all links; `&[]` clears them. `proxy_chain(&config, exit)` returns ordered
  names, including the entry only when a link was found.

## Differences and verification

Malformed edits, script errors and invalid output shapes return sanitized
errors instead of logging and silently continuing. Partial sequence mappings
are accepted; unknown operations are rejected. Global sequence edits are an
extension and run before local edits. Missing, ambiguous and repeated chain
hops are rejected before writing; lookup rejects cycles. YAML is limited to
JSON-compatible values. Top-level presentation sorting is omitted.

On macOS: build, 16 integration tests, one unit test, Clippy (`--all-targets --all-features
-- -D warnings`) and rustfmt checks passed. `tests/profile.rs` covers merge
priority, sequence quirks, cleanup, authority, script isolation, errors,
timeout, memory and chain handling. `tests/oracle` runs upstream `seq.rs`
read-only: 3 upstream tests passed and 0 differences across 12 paired cases.
Run from the repository root with `VERGE_ENHANCE` set for this command to
the absolute path of the upstream `src-tauri/src/enhance` directory:

```sh
VERGE_ENHANCE=/path/to/src-tauri/src/enhance cargo test \
  --manifest-path crates/enhance/tests/oracle/Cargo.toml \
  --target-dir crates/enhance/target -j 2
```

Other transforms have fixture coverage only. Full upstream Tauri/Boa tests,
live core routing, UI integration and other operating systems remain unverified.

## Scale and resource checks

Run offline from the repository root:

```sh
cargo test --offline --release --manifest-path crates/enhance/Cargo.toml \
  -j 2 --test scale -- --include-ignored --nocapture --test-threads=1
VERGE_ENHANCE=/path/to/src-tauri/src/enhance cargo test --offline --release \
  --manifest-path crates/enhance/tests/oracle/Cargo.toml \
  --target-dir crates/enhance/target -j 2 -- compare_bulk --ignored --nocapture
```

`tests/scale.rs` builds 3,000 SS proxies, 50,000 domain rules, and 96 selectors
with 750 references each (3,435,208 compact JSON bytes). Bulk edits remove
5,000 rules and 600 proxies, insert two rules and one proxy, and merge a DNS
flag. The script adds a rule and records the profile name. The chain case
writes and reads all 3,000 hops and checks ordered names. Each case uses one
warmup and 11 samples on an Apple M3 Pro, macOS, rustc 1.100.0, release
profile. `Instant` excludes fixture generation, input cloning and result
disposal. These are individual local runs; system load and allocation state
can change the results. No elapsed-time assertion gates tests.

| Median milliseconds | Initial crate | Optimized crate |
|---|---:|---:|
| Default | 2.62 | 1.70 |
| Bulk | 6.97 | 5.39 |
| Script | 43.28 | 36.58 |
| Chain | 1.87 | 1.02 |

The separate paired benchmark removes the DNS edit and supplies an explicit
empty proxy `prepend` array to satisfy upstream `SeqMap`. It compares all
three upstream `use_seq` calls on pre-parsed `serde_yaml_ng` data with
`apply` on `serde_json` data including edit parsing, builtins and cleanup.
All 12 outputs matched. Median times were 339.02 ms (336.46–343.35) upstream
and 5.19 ms (5.12–5.75) here. Upstream's linear deletion-list searches make
this deliberately deletion-heavy case particularly expensive. The crate
already used hash sets before this optimization pass. This comparison
doesn't measure the applications, their JS engines or typical small edits.

The default path skips empty edit passes. Unchanged and delete-only arrays
keep their allocations (tested by buffer identity), and cleanup borrows proxy
and provider names. Bulk deletions use hash membership, and group cleanup
still scans member references. Chain updates index requested hops once;
lookup records visited state in the same index used for traversal.

Script execution still includes a full JSON round trip and fresh runtime.
Input encoding stops at the byte budget; oversized output is rejected before
copying it to a Rust string. QuickJS still allocates its own JSON under the
engine heap limit. Tests exercise interruption of top-level JS, `main`,
getters and `toJSON`, then execute a clean script. The handler is installed
before context initialization and remains installed through serialization.
Returning drops the context and runtime, with no detached worker or job pump.
The deadline excludes Rust input encoding and result parsing. Native engine
work between interrupt checkpoints can overrun the deadline. Tests cover
malformed and oversized documents, heap exhaustion and recovery; they do
not establish a process RSS bound or prove leak freedom.
