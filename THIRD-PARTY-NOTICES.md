# Third-party notices

WARP-Tunnel stages upstream binaries in its Windows release. They are not authored by this repository.

- **Aether v2.4.0** — https://github.com/CluvexStudio/Aether — AGPL-3.0-only. The upstream license text is distributed in `licenses/AETHER-LICENSE`. Corresponding source: https://github.com/CluvexStudio/Aether/tree/v2.4.0
- **tun2socks v2.7.0** — https://github.com/xjasonlyu/tun2socks — MIT license text is distributed in `licenses/TUN2SOCKS-LICENSE`.
- **Wintun 0.14.1 prebuilt DLL** — https://www.wintun.net/ — the prebuilt-binaries license is distributed in `licenses/WINTUN-PREBUILT-BINARIES-LICENSE`. The Wintun DLL is kept unmodified and used by tun2socks through its supported interface. It is not the GPL-licensed Wintun source tree.

The build workflow pins these component versions and records SHA-256 hashes for the files in each release ZIP. Review the included license texts and upstream terms before redistributing. WARP-Tunnel is not affiliated with or endorsed by Cloudflare, WireGuard, Wintun, CluvexStudio or the maintainers of tun2socks. Trademarks and product names remain with their respective owners.
