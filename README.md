# WARP-Tunnel

A Windows 10/11 x64 desktop client for Cloudflare WARP using the **Aether** tunnel engine. The only routing mode is **WARP+Tunnel**: a device-wide IPv4 TUN using Wintun and tun2socks. There is no Windows System Proxy mode and no Chain Proxy feature.

## Default mode

**WARP+Tunnel** is selected automatically. Press Connect to start the Aether tunnel and route the Windows IPv4 default route through Wintun.

```text
Windows IPv4 traffic
        |
        v
Wintun virtual adapter
        |
        v
tun2socks
        |
        v
Aether local SOCKS5
        |
        v
Cloudflare WARP / MASQUE tunnel
        |
        v
Internet
```

- Aether owns the WARP tunnel, MASQUE transport, endpoint discovery and tunnel validation.
- Wintun provides the Windows virtual network adapter.
- tun2socks forwards IPv4 packets from Wintun to Aether's local SOCKS5 listener.
- The app checks that Aether's SOCKS5 proxy can establish a real CONNECT request before installing the TUN route.
- The app journals route changes and attempts recovery after an interrupted session.

## Optional advanced settings

The normal profile is MASQUE over HTTP/2. Optional engine settings are available in the collapsed advanced panel, including transport, endpoint scan, fragmentation and quick reconnect. The routing mode itself is not optional: this app always uses device-wide IPv4 TUN.

## Windows permissions

The app starts normally. When connecting, Windows displays a UAC consent prompt if elevation is required. This is necessary because Windows protects virtual adapter configuration and system routing-table changes. The app cannot silently grant itself administrator privileges. You do not need to manually choose **Run as administrator**.

## IPv4 scope and limitations

1. **IPv4 only by design.** IPv6 is not captured by this build. If the Windows network has working IPv6, IPv6 traffic can continue outside the tunnel. Disable IPv6 on the relevant Windows interfaces if you require IPv4-only operation.
2. The TUN route captures the IPv4 default route. Local/physical routes for the outer Cloudflare endpoint are retained to prevent the tunnel from routing itself recursively.
3. DNS is configured on the Wintun adapter to use 1.1.1.1. This build does not yet provide a verified DNS-leak test or a complete fail-closed kill switch. Do not treat it as leak-proof until those protections have been implemented and tested.
4. Some network environments, captive portals, endpoint security products, or competing VPNs may interfere with virtual adapters and route changes.
5. A successful Windows build does not prove the tunnel works on every network. Validate it on a Windows test machine and verify the public IPv4 address and DNS behaviour after connecting.

## Download

Open **Actions → Build WARP-Tunnel for Windows**. After the workflow succeeds, open the run and download the artifact named **WARP-Tunnel-windows-x86_64**. The ZIP includes the GUI, Aether, tun2socks, Wintun runtime and license notices.

Keep all executable/runtime files together in the extracted folder.

## Run

1. Extract the ZIP to a permanent folder.
2. Run `WARP-Tunnel.exe`.
3. Keep the default **WARP+Tunnel** profile selected.
4. Press **Connect** and approve the Windows UAC prompt.
5. Press **Disconnect** before closing the application.

## Build from source

Requirements: Rust stable, Visual Studio Build Tools with the MSVC C++ workload, and Windows 10/11 x64.

```powershell
cargo build --release --target x86_64-pc-windows-msvc
```

The GitHub Actions workflow downloads and stages the official runtime binaries and creates the distributable ZIP.

## Upstream projects and licenses

- [Aether](https://github.com/CluvexStudio/Aether) — AGPL-3.0-only tunnel engine.
- [tun2socks](https://github.com/xjasonlyu/tun2socks) — TUN-to-SOCKS bridge; its license is included in the release ZIP.
- [Wintun](https://www.wintun.net/) — virtual network adapter runtime; its prebuilt-binaries license is included in the ZIP.

WARP-Tunnel is marked AGPL-3.0-only. Review the included third-party license notices before redistribution.

## Project status

Early implementation. The Windows build pipeline must pass, and device-wide IPv4 routing, DNS behaviour, route recovery and disconnect behaviour must be tested on a real Windows machine before using it as a daily-driver VPN.
