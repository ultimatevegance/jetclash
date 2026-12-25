# Rule library

Use **Rules → Rule library** to add a maintained list to the active profile. JetClash includes a catalog of 22 lists. Opening it makes no network request. Every list starts uninstalled, and each profile has its own choices.

## Example: use a proxy group for GitHub

1. Select the profile in **Profiles**. Open **Rules → Rule library**, search for `GitHub`, and select the result from `MetaCubeX/meta-rules-dat`.
2. Review the repository, file, and license. Choose **Direct** or **Mihomo** and select **Download preview**. Direct connects to the publisher's GitHub endpoint without using an application proxy. Mihomo sends the download through JetClash's running mixed listener, using its current routing policy. A failed download stays on the chosen route. The downloader refuses redirects.
3. Review the entry count, examples, size, download time, and SHA-256. Choose a **Policy**: an existing group, `DIRECT`, or `REJECT`. The download route and the traffic policy are separate choices.
4. Start with **Before MATCH**. Check the proposed rule number and select **Review & apply**. Confirm the profile, policy, and position. Cancelling the preview leaves the current configuration unchanged.
5. Use **Rule** mode and open a new connection. In **Connections**, inspect its matched rule, payload, and proxy chain. A prior rule can win; an existing connection may continue using its original route.

## Compare connections before and after a change

1. Start the core in **Rule** mode. In the original application, open a connection you want to check and keep it active.
2. In **Rules → Rule library**, prepare a list as above. Select **Compare connections** before applying. The button appears when a valid proposal changes the enabled lists, their contents, policy, or priority. A newer download date alone makes no difference.
3. Select a target to inspect **Previous list**, **Candidate list**, the matched rule, and the chain. Use **Back** to return to the results. If the connection is missing, open it again and select **Compare again** to replace the baseline. An empty baseline has no apply button.
4. Select **Review & apply** and confirm the change. Keep the comparison open. In the original application, make a **new connection** to the same destination. Refreshing a page may reuse an old connection. Select **Check new connections** while the new one is active. Each check compares a fresh snapshot with the original baseline.

For example, a target marked **Added** in a GitHub list update might still show **Same route** and **Matched other rules** after you reconnect. Check for an earlier rule that already handles that host. To make a local exception, see [Create or edit a rule from a connection](network-debugging.md#create-or-edit-a-rule-from-a-connection).

### Read the results

- **Membership** compares the previously enabled copy with the candidate offline. A disabled or absent list counts as previously inactive. **Added**, **Removed**, **Still listed**, and **Outside list** describe targets in the baseline. They do not predict which rule wins. A missing process name or destination IP gives **Unknown** for a list that needs it. An IP recorded later may have been unavailable when Mihomo chose the rule.
- **Rule match** uses new connections. **Matched this list** means Mihomo reported `RuleSet` with the candidate's provider name. **Matched both** means some connections matched that list and others matched other rules.
- **Route changed** and **Same route** compare the rule, payload, ordered chain, and reported proxy providers. Changing a group can change the route even if both chains end in `DIRECT`. **Mixed routes** means more than one route appeared on either side. Use **Previous route** and **Next route** to inspect them.
- **Old only** means only existing connections were seen for that target. **No new connections** means no comparable connection was seen. **Unknown** flags incomplete or ambiguous evidence. See [how snapshots are compared](network-debugging.md#how-snapshots-are-compared) before drawing conclusions.

### Cancel, undo, or share

**Cancel** stops a read. Cancelling a repeat read keeps the last completed comparison. Cancelling an apply or undo confirmation leaves the configuration as it was. If a check fails, JetClash hides the results and copy action. Retry the check; undo can still be available.

To reverse a change applied here, select **Undo this change** and confirm. This removes a newly added list or restores the previous copy, enabled state, policy, and order. Stay in **Rule** mode with the same running core, active profile, and routing settings. **Done** or leaving the comparison ends undo and keeps the saved change. A core restart or routing change can also end the comparison.

**Copy counts only** copies totals for the whole comparison, even from a filtered view or target detail. It omits addresses, names, rule contents, chains, IDs, and timestamps. Screenshots can expose those details.

## Priority and matching

Mihomo uses the **first matching rule**. By default JetClash inserts the list after the profile's specific rules and before its first `MATCH` or `FINAL`. Without a catch-all, it appends the list. **At the top** takes precedence over existing exceptions, including local network exceptions. Use the up and down controls to reorder lists at the same priority.

- Domain lists keep the publisher's matching syntax. A plain `example.org` matches that name exactly; `+.example.org` also covers subdomains. The HaGeZi TIF Mini file contains exact names.
- IPv4 and IPv6 lists use `no-resolve`. An IP rule skips a destination whose address is still unknown; it does not force a DNS lookup.
- Process rules depend on the process name reported by Mihomo. It may be unavailable on some operating systems or for some connections.

Lists can overlap or contain false positives. For a blocked service, check the rule payload first. Open **Added**, disable the suspect list, and retry with a new connection. Prioritize a narrower exception if appropriate.

## Updates, persistence, and recovery

- **Check for Updates** downloads a new preview. Confirm to replace the saved copy. A subscription refresh keeps the list and its policy. If the target group disappears, choose another policy or disable the binding before retrying the change.
- **Disable** keeps the local copy for offline use. **Remove** deletes it from the current profile. Existing backups can still contain earlier copies.
- JetClash stores the original response, checksum, and policy with the profile. Backups contain this information and may also include private subscription credentials. Keep them private. Exporting the original profile YAML alone does not export library settings.
- Runtime configuration uses local, versioned file providers and `RULE-SET` entries. Their names include the source ID and a prefix of the content digest. The source YAML stays unchanged. The core's ordinary provider refresh does not update these files.
- Each list is limited to 16 MiB and 500,000 entries. The complete saved application state, including all profiles and lists, must fit within 64 MiB. Disabling a list retains its storage; remove unused copies to free space.
- The application backs up the previous state before a library change. It validates the configuration and checks the running core's provider counts, rule positions, and policies. A failed change triggers recovery. If recovery also fails, check core status and the last backup before retrying. With the core stopped, validation runs without starting listeners; the live checks run on the next start.

## Sources and terms

The [catalog](../src/rules/catalog.rs) fixes the publisher, branch, file, and accepted format. These branches change over time. The checksum identifies the exact response and detects corruption of a saved copy. It cannot establish the accuracy or authorship of a publisher's latest list.

| Publisher | Lists | Project license |
| --- | --- | --- |
| [MetaCubeX/meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat/tree/meta/geo/geosite) | Advertising domains, GitHub, GitLab, Docker, OpenAI, YouTube, Netflix, Spotify, Disney+, Telegram, Apple, Google | [GPL-3.0](https://github.com/MetaCubeX/meta-rules-dat/blob/master/LICENSE) |
| [Loyalsoldier/clash-rules](https://github.com/Loyalsoldier/clash-rules) | Ads and trackers, local domains, LAN and reserved addresses, Telegram IPs, utility processes, direct domains, proxy domains, GFWList | [GPL-3.0](https://github.com/Loyalsoldier/clash-rules/blob/master/LICENSE) |
| [HaGeZi DNS Blocklists](https://github.com/hagezi/dns-blocklists) | Threat domains, TIF Mini | [GPL-3.0](https://github.com/hagezi/dns-blocklists/blob/main/LICENSE) |
| [gaoyifan/china-operator-ip](https://github.com/gaoyifan/china-operator-ip) | Mainland China IPv4 and IPv6 prefixes (`china46.txt`) | [MIT](https://github.com/gaoyifan/china-operator-ip/blob/master/LICENSE) |

The application distributes the catalog. Users download the selected lists from the publishers. Individual upstream datasets may have additional terms. Review the publisher's attribution and use conditions before downloading, sharing a backup, or redistributing any data. The separately bundled GeoIP and GeoSite databases are documented in [engine preparation](../engines/README.md).
