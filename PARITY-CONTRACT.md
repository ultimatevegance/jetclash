# JetClash acceptance contract

Accept one observable behavior at a time. Record the build, OS, architecture, desktop session, Mihomo version, input fixture and initial state. The [implementation and verification guide](PORTING.md) lists current evidence and the limits of each test.

## What to check

| Operation | Required observations |
| --- | --- |
| User action | Entry point, availability, confirmation, visible result, saved choice after reopening and an actionable error on failure. Check the window, tray, shortcut and deep link separately wherever each applies. |
| Profile change | Source content, subscription metadata, effective YAML, ordered nodes and rules, selected group members and actual route to a controlled destination. Check preview, validation, activation and refresh separately. |
| Controller operation | Authentication, mode, selection, delay state, provider results, connections, traffic and logs. Check the running instance after a reload and verify shutdown releases the controller. |
| Persistent change | Compare the live state and reopened state after success, rejected input and an injected write failure. Check that stale downloads, editors and confirmations cannot overwrite newer choices. Record any loss of service or failed recovery. |
| System change | Capture the original settings in a disposable environment. Verify the requested effect independently, then inspect the result after disable, exit and recovery. Check that intervening changes made outside JetClash survive cleanup. |

Keep byte counts as `u64` until display. Distinguish an unknown value from zero, a failed measurement and a stale sample. Compare ordered results with ties, malformed input and missing fields. Allow differences in dynamic ports, timestamps, formatting and layout when the intended action, data and outcome remain observable.

For connection reports, inject identifying strings into every grouping field and inspect the copied text. Check counts and byte totals against the opening snapshot. A connection can carry multiple HTTP requests; a polling gap can hide an entire connection.

## How to record a result

Use a separate row for each environment and operation:

```text
Build / OS / architecture / desktop / core:
Action / fixture / initial state:
Expected result / observed result:
Failure injected / recovery / state after reopening:
Evidence: fixture | real core on loopback | native UI | live system
Outcome: passed | failed | unverified | unsupported
Remaining checks / sanitized evidence:
```

Mark an unrun or skipped case **unverified**. Use **unsupported** for a missing implementation. A passing fixture establishes only the behavior it exercises. Record live system results separately for each OS, including permission denial and cleanup. Keep external services, system credentials, proxy changes, TUN and exclusive service starts outside the offline suite. Require explicit authorization and a recovery plan before testing them.

Publish synthetic examples or reviewed, redacted results. Omit subscription URLs, credentials, raw profiles, identifying connection details and private logs. For performance measurements, record workload, duration, hardware, build mode and metric; limit conclusions to that experiment.
