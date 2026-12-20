# Profile DNS overrides

Select a profile and open **Settings → Network → DNS override**. New imports start with the profile’s DNS. Saving with the switch on enables Mihomo DNS for that profile and authorizes the override of its current resolver policies. Saving with the switch off keeps your edits for later. The original profile YAML stays unchanged.

## Inheritance and review

- Blank fields and **Auto (inherit)** keep the profile value. Advanced YAML applies first: a `dns` section there replaces the profile’s entire `dns` section before the override applies.
- Each supplied field replaces its whole value, including ordered policy mappings. Explicit `false` takes effect. Use `{}` to clear a mapping, including top-level `hosts`, and `[]` to clear upstream, fallback, direct or proxy server lists or the fake IP filter. Bootstrap DNS accepts IP addresses or `system`.
- **Route DNS requests by rules** requires a nonempty `proxy-server-nameserver` list. Inherited servers count. TUN enables DNS independently and supplies defaults for missing settings. Saving a DNS override leaves TUN and the OS resolver settings unchanged.

JetClash pauses an enabled override when the subscription source is replaced or a provider adds, removes, changes or reorders nonempty entries in `proxy-server-nameserver`, `proxy-server-nameserver-policy` or `nameserver-policy`. Comments and unrelated edits leave approval intact. Older shared overrides require approval per profile when any of these settings is nonempty.

**Paused** skips the override and keeps your edits. Reverting the provider’s changes leaves it paused. Review the active profile, turn the override on and save to approve it again.

## Optional DNS listener

JetClash strips `dns.listen` from the profile. An enabled override also drops any listener from Advanced YAML. To open a listener explicitly, enter `listen: 127.0.0.1:1053` in **Additional fields · YAML** using an available port. With the override off, Advanced YAML can supply its own `dns.listen` when DNS is enabled.

- Use a specific local IPv4 or bracketed IPv6 address and a nonzero port. Hostnames, wildcards, multicast, broadcast, scoped IPv6 and IPv4-mapped IPv6 addresses are rejected. LAN sharing must be on for non-loopback addresses, which can expose DNS to other devices.
- Reserve the port for both TCP and UDP. Avoid proxy, controller and forwarding port conflicts. Remove advanced inbound listeners and tunnels. On macOS, Windows and Linux, JetClash checks that the local core owns both sockets at the exact address. This check sends no DNS queries.
- Changing an active listener address or its `listen-routing-mark` restarts the local core and interrupts its connections. JetClash ignores socket marks from subscriptions. If you need a mark on Linux, specify it alongside the listener in your local settings.
- Turn off TUN before a change that requires a restart. With TUN active, use an independent upstream resolver. Avoid `system`, `dhcp://`, the system stub, the local listener itself and the TUN address pools. These can send a lookup back to the same resolver.
- [Direct UDP forwarding on macOS](port-forwarding.md#udp-on-macos) requires a native IPv6 target with Mihomo DNS and sniffing both off. Removing `listen` alone leaves DNS resolution enabled if the override is on.

**Backup restore** removes DNS listeners from Advanced YAML and pauses enabled overrides containing a listener, including those on inactive profiles. Review the saved address and port on this computer before enabling each override again.

## TUN and the system resolver

In a [managed TUN session](../README.md#local-access-and-system-privileges) on macOS or Windows, **Automatic** DNS selects `hijack` with automatic routing and `disabled` otherwise. Disabling system DNS registration leaves the adapter’s packet interception settings separate. Review both **DNS mode** and **DNS hijack**.

The adapter uses `198.18.0.1/30` and, for dual stack, `fdfe:dcba:9876::1/126`. The corresponding resolver addresses are `198.18.0.2` and `fdfe:dcba:9876::2`. Keep the default Fake IP pools (`198.18.0.1/16` and `fdfe:dcba:9876::1/64`). More specific private domains and applications with independent resolvers may follow other paths. On Linux the existing systemd-resolved stub must already be active. JetClash leaves `/etc/resolv.conf` in place.
