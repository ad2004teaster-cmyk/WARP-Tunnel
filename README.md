# WARP-Tunnel

A Windows 10/11 x64 desktop client for Cloudflare WARP using the **Aether** tunnel engine. The project is written in Rust and provides two Windows routing modes inspired by the architecture of [ShiTmoZ/A](https://github.com/ShiTmoZ/A), without copying that project's source code or UI assets.

## Architecture

```text
                         Cloudflare WARP / MASQUE
                                  ▲
                                  │ encrypted tunnel
                           Aether tunnel core
                                  ▲
                    local SOCKS5  │  HTTP CONNECT
                  127.0.0.1:1819  │  127.0.0.1:1820
                         ▲        │        ▲
                         │        │        │
        ┌────────────────┴───┐    │   ┌────┴─────────────┐
        │ True TUN           │    │   │ Windows Proxy    │
        │ Wintun + tun2socks │    │   │ WinINET settings │
        └────────────────┬───┘    │   └──────────────────┘
                         ▲        │
                  Windows IPv4    │
                    traffic       │
                                  │
                         Browser / WinINET apps
```

- **Aether** owns the WARP identity, MASQUE/HTTP2/HTTP3 and WireGuard transports, endpoint discovery, tunnel validation and local proxy servers.
- **True TUN** uses the official Wintun runtime and tun2socks to forward Windows IPv4 packets into Aether's local SOCKS5 proxy.
- **System Proxy** points Windows Internet Settings at Aether's local HTTP proxy.
- The app sends a real HTTP CONNECT or SOCKS5 CONNECT request to a test host through Aether before enabling either route mode.
- Windows proxy settings are backed up and restored. TUN route changes are journaled so the app can attempt route recovery after an interrupted session.

## Features in this build

- Rust native desktop UI (egui).
- MASQUE over HTTP/2 (TCP 443) and HTTP/3 (QUIC), plus WireGuard, gool and MASQUE-in-MASQUE modes supported by the Aether core.
- Aether endpoint scan, IP family and obfuscation profile settings.
- Optional HTTP/2 ClientHello fragmentation.
- True TUN using Wintun + tun2socks.
- Windows Internet Settings proxy mode.
- Live Aether stdout/stderr diagnostics.
- Local settings persistence.
- Startup recovery for a saved Windows proxy backup and TUN route journal.
- Windows x64 release workflow that stages the upstream engine binaries and their license notices.

## Important network behaviour and limitations

1. **True TUN currently routes IPv4 only.** IPv6 is not captured by this build. Select IPv4 while using True TUN. If your Windows network has working IPv6, IPv6 traffic may continue outside this tunnel; this build does not claim a zero-leak or IPv6 kill-switch guarantee.
2. The desktop app starts as a normal user. When you enable True TUN, it requests Windows UAC approval and relaunches an elevated session because creating a virtual adapter and changing system routes are privileged Windows operations. System Proxy mode normally does not require elevation. Windows does not permit a standard-user app to silently grant itself those privileges.
3. TUN mode adds physical-interface routes for the known Cloudflare Anycast ranges and the selected IPv4 peer when Aether reports it. This avoids routing the outer tunnel back into itself. If Aether uses a gateway outside those ranges and its peer is not detected in logs, validate routing on that network before relying on TUN.
4. The System Proxy option affects applications that honour Windows/WinINET proxy settings. Some apps, games, services and command-line tools ignore them.
5. The UI performs a real proxy CONNECT check before applying routes. Aether also performs its own tunnel data-plane validation. The app does not yet run a separate external IP/DNS leak test.
6. If Windows shuts down unexpectedly during a TUN session, reopen WARP-Tunnel as Administrator once so it can process the saved route recovery journal. Keep the bundled binaries together in the same folder.

## Download

Open **Actions → Build WARP-Tunnel for Windows → Run workflow** if no run has started automatically. After the run succeeds, open that run and choose **Artifacts → WARP-Tunnel-windows-x86_64**. The ZIP contains:

- `WARP-Tunnel.exe`
- `aether.exe`
- `tun2socks.exe`
- `wintun.dll`
- README, third-party notices, license texts and SHA-256 hashes

Extract the ZIP to a permanent folder. Do not move the EXE away from the three engine/runtime files.

## Run

1. Extract the ZIP.
2. Run `WARP-Tunnel.exe`.
3. For all-IPv4 routing, choose **True TUN · Wintun**. The app requests UAC approval when needed; you do not need to manually choose “Run as administrator”.
4. For browser/system proxy routing, choose **Windows System Proxy**.
5. Leave the default MASQUE + HTTP/2 settings initially and press Connect.
6. Press Disconnect before closing the app or switching routing modes.

## Build from source

Requirements: Rust stable, Visual Studio Build Tools with the MSVC C++ workload, and Windows 10/11 x64.

```powershell
cargo build --release --target x86_64-pc-windows-msvc
```

The executable is written to:

```text
target\x86_64-pc-windows-msvc\release\warp-tunnel.exe
```

The release workflow downloads and stages the official runtime binaries. Building the GUI locally does not download those binaries automatically.

## Upstream projects and licenses

- [Aether](https://github.com/CluvexStudio/Aether) — AGPL-3.0-only tunnel core. This app uses the official executable; it does not reimplement WARP or MASQUE.
- [tun2socks](https://github.com/xjasonlyu/tun2socks) — upstream TUN-to-SOCKS bridge. Its license is included in the release ZIP.
- [Wintun](https://www.wintun.net/) — WireGuard project's virtual network adapter runtime. Its license is included in the release ZIP.
- [Reference architecture: ShiTmoZ/A](https://github.com/ShiTmoZ/A) — used to understand the dual-routing concept; no source files or proprietary artwork are copied.

WARP-Tunnel is marked AGPL-3.0-only. Review all bundled third-party licenses before redistributing the application. The corresponding source and license obligations of Aether and tun2socks continue to apply to bundled distributions. Wintun's prebuilt DLL has its own separate distribution terms; the official prebuilt-binaries license is included in the ZIP.

## Project status

Early integrated implementation. The Windows build pipeline must pass, and True TUN must be tested on a disposable Windows machine with a recovery path before this should be treated as a daily-driver VPN.
