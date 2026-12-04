# WARP-Tunnel

A Windows 11 desktop frontend for the Aether tunnel engine.

WARP-Tunnel does not reimplement VPN protocols. It supervises the official Aether executable, passes documented command-line options, stores local UI preferences, and displays engine output.

## Features

- Native Rust desktop interface using egui/eframe.
- Start and stop the Aether process.
- Choose MASQUE, WireGuard, WireGuard-over-MASQUE (gool), or MASQUE-in-MASQUE (mim).
- Configure scan mode, IP version, obfuscation, HTTP/2, and quick reconnect.
- Configure a loopback-only SOCKS5 endpoint and copy its proxy URI.
- Live stdout/stderr log display.
- Persist UI settings in the user's application config directory.
- Windows CI build workflow.

## Requirements

- Windows 10/11 x86_64.
- Aether official Windows x86_64 release (aether.exe).
- Rust stable only if building from source.

## Install Aether

Run PowerShell from the repository folder:

    Set-ExecutionPolicy -Scope Process Bypass
    .\scripts\install-aether.ps1

The script downloads the official Aether Windows archive and extracts it under:

    %LOCALAPPDATA%\Programs\WARP-Tunnel\engine

Copy the full path to aether.exe into the Aether executable field in WARP-Tunnel.

## Build

    cargo build --release

The executable is at target\release\warp-tunnel.exe.

## How it works

WARP-Tunnel starts Aether as a child process. It passes explicit CLI arguments so Aether does not need interactive setup prompts. The Aether identity/configuration file is stored in the WARP-Tunnel application config directory as aether.toml; UI preferences are stored alongside it as settings.toml.

The default local proxy is 127.0.0.1:1819. Configure a browser or another application to use socks5h://127.0.0.1:1819. The app deliberately does not change Windows global proxy settings. The SOCKS5 listener has no authentication and must remain bound to loopback; do not expose it to your LAN or the public internet.

## First implementation limitations

- This is a process-supervisor GUI, not a Windows kernel VPN adapter. Aether exposes SOCKS5; applications must use that proxy unless a separate TUN-to-SOCKS layer is added.
- The UI reports child-process state and shows engine logs. It does not yet verify end-to-end connectivity by making a request through the proxy.
- Disconnect terminates the Aether process. Process-tree termination must be added if the engine later spawns detached helpers.
- The installer downloads the latest upstream Aether archive. Review the upstream release and checksum before distributing a bundled installer.
- This implementation has not yet been validated on a real Windows machine.

## Aether license

Aether is distributed under AGPL-3.0-only. If you redistribute Aether, modify it, or combine it into a distributed product, review and comply with upstream license obligations. This repository's code is marked AGPL-3.0-only too. Keep the upstream license and corresponding source available when redistributing the engine.

- Aether source: https://github.com/CluvexStudio/Aether
- Aether license: https://github.com/CluvexStudio/Aether/blob/main/LICENSE
- Aether releases: https://github.com/CluvexStudio/Aether/releases

## Status

Early functional foundation. Build and test on Windows before using it as a daily network tool.
