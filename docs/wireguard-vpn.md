# System WireGuard VPN

The AArch64 Moto G Play 2024 (Fogona) can route ordinary network clients through an image-owned WireGuard service. Its Radio runs the same native lwIP stack used for normal Wi-Fi sockets. The kernel and Open Runtime continue to enforce per-app network permissions.

## Configuration

1. Transfer an existing authorized WireGuard profile to `/data/wireguard.import` using the owner's development transfer.
2. Open WireGuard and choose **Import profile**, then **Connect**.
3. The screen reports Connected after a WireGuard authentication succeeds. Settings also shows the system route and can explicitly disconnect the VPN.

The profile accepts one IPv4 local address, a numeric IPv4 or DNS hostname peer endpoint, a list of DNS servers, `AllowedIPs = 0.0.0.0/0`, an optional preshared key and keepalive, and an MTU between 1280 and 1420. Common dual-stack provider profiles may include IPv6 addresses and IPv6 AllowedIPs, which are preserved as configuration metadata while IPv6 traffic remains blocked. The native interface uses the first usable IPv4 DNS server in the supplied order. Profiles with no IPv4 address, no IPv4 DNS server or an IPv6-only peer are unsupported. The active profile is `/data/wireguard.conf`; both names are protected by the OS's per-app file policy. Import validates the entire file without DNS or network traffic before replacing it, and profile removal requires a second tap. No keys appear in the interface or logs.

The app only connects when requested. For a hostname, its genuine A record is obtained through a privileged, bounded Radio lookup while the VPN route is off and the app is in the foreground. This is the normal Wi-Fi DNS route, before VPN protection starts. The resolved IPv4 endpoint is pinned for the running engine and the app does not persist it across exits. Normal Radio DNS caching and TTL apply only to a new explicit lookup while off. The native physical egress gate blocks ordinary DNS once the route is protected, including carrier failure. If the descriptor is revoked and a hostname requires a new lookup while traffic is locked, use a numeric IPv4 endpoint or explicitly disconnect before reconnecting. The app never releases the kill switch to resolve a hostname automatically.

The initial native implementation uses the phone's joined Wi-Fi network for WireGuard's UDP transport. After a Wi-Fi interruption the engine waits on the same descriptor, drops stale queued output and authenticates a new handshake when Radio returns. The route stays protected throughout. Revocation and non-carrier device errors still end the engine and leave the route locked. Phone Internet, native cellular and IPv6 are blocked while protection is active. The WireGuard binary is built only for the AArch64 Moto G Play 2024; other Violet images keep their existing application catalogue.

## Packet path and protection

The Sentinel permits the privileged device `/dev/violet/vpn` only with the image System capability, and the Open Runtime additionally verifies the authenticated `/apps/wireguard` executable and process identity. The network bridge holds a single claim with a monotonically increasing generation and rejects stale or other-owner operations.

The service exchanges framed IP and UDP payloads across the bridge's two packet mailboxes. Radio owns the peer-bound UDP PCB and L3 tunnel interface. The Fogona lwIP route and source hooks, tunnel DNS, and separate physical ingress/egress filters ensure normal socket traffic cannot bypass the tunnel. Protection starts with the route request; it remains when the service closes, is reaped, stops heartbeating, the Wi-Fi link is lost or Radio restarts. The owner must explicitly stop the VPN to restore ordinary routing.

The packet device does not grant ordinary apps raw access or a route bypass. Radio receives only the configured peer's datagrams on the dedicated UDP PCB. WireGuard validates authenticated packets, and both the packet service and network interface validate packet bounds and the local IP address before injection.

## Verification

- The network bridge host integration test exercises exclusive claims, malformed requests, packet-sized writes and reads, mailbox backpressure, restart locking and explicit stop.
- The Sentinel policy host test verifies that the system VPN device and stop command require the image System capability.
- `make test-net-lwip` exercises the Fogona native VPN path with the repository-pinned lwIP, including DNS, stale routes, physical ingress and egress, cellular isolation, heartbeat and restart behavior.
- The standalone WireGuard engine test exercises genuine authenticated packets through a connected UDP peer, including replay, tamper, MTU, source/destination checks and device revocation.
- The carrier-loss engine fixture exercises a temporary `ENETDOWN` with queued output, fresh authentication on the same descriptor, and terminal revocation. The native resolver fixture checks exact claims and sequence, genuine IPv4 DNS bootstrap, stale responses, and refusal to query while protected.

The initial implementation requires a physical Fogona trial with a dedicated peer before making any claims about handset performance, live network interoperability or failure recovery on real firmware. The normal Fogona factory-firmware inputs and signed image build are required for that trial.
