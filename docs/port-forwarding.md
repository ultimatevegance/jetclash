# Local port forwarding

Each forward sends TCP, UDP or both to one fixed host and port. JetClash listens only on `127.0.0.1`. **Any process on this computer can use an enabled forward.** Check that the destination is safe to share locally.

1. Open **Settings → Network → Port forwarding → Add**. Choose a protocol, an unused local port, and the target host and port. You can save up to 64 entries, including paused ones.
2. Leave the policy blank (**Follow rules**) to use the current routing mode and its rules. To pin a route, choose a node or group defined inline in the profile. Before switching profiles, make sure the new profile has that policy or pause the forward first.
3. Save, review the destination and enable the entry. New and restored entries start paused. With the core running, point your application at `127.0.0.1` and the local port. Pause the entry to stop forwarding.

Saving changes or hot reloading the core may interrupt existing sessions. JetClash pauses forwarding while it saves a routing mode or node change. If saving fails, it discards queued traffic and resumes forwarding only after restoring the previous route. Node choices saved in JetClash belong to one profile, even if other profiles use the same group name.

During a hot reload, JetClash keeps the original UDP ports reserved until the change is saved. Datagrams sent during a switch can be dropped. A full core restart releases the ports. If another app takes one, free the port or choose a different one before restarting.

## Choosing a UDP proxy

For a **UDP** or **TCP/UDP** forward, check that both the node and its server support UDP over the selected transport. With the bundled Mihomo v1.19.35, VLESS over HTTP/2 (`network: h2`) can deliver a request but lose its reply. The Trojan adapter treats `http` and `h2` as plain TCP/TLS instead of using the configured HTTP transport.

JetClash blocks these combinations when you pin the forward to an individual node. You can keep the entry paused, select a compatible node, or choose TCP only. JetClash leaves the original profile unchanged. If you use rules or a group, check which node it selects: a later choice can change the effective transport.

## UDP on macOS

On macOS, a dual-stack UDP socket can reuse an existing IPv4 port. The OS can then deliver a reply to the wrong local process. For **UDP** and **TCP/UDP**, use one of these routes:

- **Through a proxy:** Select an individual node from the profile's `proxies` list with `udp: true`. VLESS, VMess and Trojan can use TCP, WebSocket or gRPC. VLESS and VMess also support `network: http`, and VMess can use `network: h2`. For Shadowsocks, set `udp-over-tcp: true`. These options allow IPv4, IPv6 and hostnames. Omit `dialer-proxy`, `plugin` and `smux`.
- **Direct:** Select `DIRECT` and enter a native IPv6 address such as `::1`. Mihomo DNS and sniffing must both be off to prevent destination remapping. This excludes TUN. IPv4-mapped addresses such as `::ffff:127.0.0.1` still use IPv4.

With no proxy nodes or proxy providers in the profile, **Follow rules** and groups containing only built-in policies can also use the direct IPv6 settings. `REJECT` and `REJECT-DROP` can block traffic. JetClash checks the effective configuration again on a profile change. Unsupported combinations can be saved paused. JetClash keeps the previous configuration if activation fails and never switches a rejected route to `DIRECT`.

After a UDP forward has been active, changing the underlying profile or DNS configuration can restart Mihomo on macOS, interrupting other connections. This prevents a delayed packet from using a replacement policy with the same name, even after a pause. Changing only the forwarding entries can still use hot reload.

The app using the forward still connects to `127.0.0.1`. These limits apply to local port forwarding only. TCP-only entries keep their usual routing options.

## What happens on pause

JetClash closes its local sockets and the streams attached to them. Each stream reaches Mihomo through a private, authenticated loopback listener. These listeners use temporary TLS identities trusted by JetClash alone. The system certificate store stays unchanged.

An outbound connection that Mihomo already started can finish dialing after the pause. Data already handed to the core can still reach the target. JetClash checks for connections belonging to retired listeners for 12 seconds, including while the window is hidden. It retries a failed final check up to four times. A fresh listener gets a different identity even when it uses the same policy and local port.

Cleanup is best effort. An unusually long dial, an unavailable controller, or a connection table above 64 MiB can leave a connection visible until Mihomo closes it. If necessary, close the individual connection in **Connections**. Stopping the core ends all its connections, including unrelated traffic.

## If activation fails

- Choose a port free of other listeners, including JetClash proxy, DNS, controller and forwarding ports. For TCP/UDP, both transports must be available.
- If a local app continuously sends UDP traffic during a change, stop sending, then try again. JetClash can refuse to activate a forward if it cannot clear the old queue.
- Avoid loops. JetClash rejects direct references to its own listeners via `localhost` or a loopback IP. Validation does no DNS lookups. Mihomo resolves domain names at runtime, so check that changing DNS records cannot route traffic back to a listener.
- Pause active forwards before using advanced `inbounds` or `tunnels` or allowing sniffing to override the destination. With TUN active, turn it off first if a configuration change requires a core restart.

## UDP and resource limits

- Keep each UDP payload at or below 16 KiB (16,384 bytes). Larger packets from local applications are discarded before reaching Mihomo, leaving the current session intact. The OS or selected route may impose a smaller limit.
- All forwards share 256 active TCP connections and UDP sessions combined. A UDP session is specific to the forwarding port and the sender's IP and port. It expires after 90 seconds without traffic in either direction. Opening the local bridge and writing each UDP packet each have a 3-second timeout.
- Each UDP session can queue 64 packets, including during setup. Queued and in-flight UDP requests share an 8 MiB payload budget. At capacity, new connections or packets can be dropped. Reduce bursts or reuse a UDP socket to avoid creating extra sessions.
- Check **Logs** for `UDP forwarding drops`. JetClash reports counts for oversized packets and capacity limits at most once every five seconds, without logging addresses or payloads.
