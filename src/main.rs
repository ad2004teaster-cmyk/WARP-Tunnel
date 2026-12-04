#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{Read, Write},
    net::TcpStream,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::mpsc::{self, Receiver, Sender},
    thread,
    time::{Duration, Instant},
};
use eframe::egui;

#[cfg(windows)]
mod platform;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
struct Settings {
    protocol: String,
    transport: String,
    scan: String,
    ip_version: String,
    noize: String,
    route_mode: String,
    socks_address: String,
    http_address: String,
    fragment: bool,
    quick_reconnect: bool,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            protocol: "masque".into(),
            transport: "h2".into(),
            scan: "balanced".into(),
            ip_version: "4".into(),
            noize: "firewall".into(),
            route_mode: "tun".into(),
            socks_address: "127.0.0.1:1819".into(),
            http_address: "127.0.0.1:1820".into(),
            fragment: true,
            quick_reconnect: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State { Disconnected, Connecting, Connected, Disconnecting }

struct App {
    settings: Settings,
    state: State,
    engine: Option<Child>,
    tun: Option<Child>,
    tun_ready: bool,
    active_peer: Option<String>,
    active_settings: Option<Settings>,
    connect_started: Option<Instant>,
    probe_pending: bool,
    proxy_ready: bool,
    next_probe_at: Option<Instant>,
    probe_generation: u64,
    engine_marker: PathBuf,
    proxy_backup: PathBuf,
    tun_marker: PathBuf,
    config_path: PathBuf,
    tx: Sender<String>,
    rx: Receiver<String>,
    logs: Vec<String>,
    error: Option<String>,
    show_about: bool,
}

impl App {
    fn new() -> Self {
        let (tx, rx) = mpsc::channel();
        let root = dirs::config_dir().unwrap_or_else(|| PathBuf::from(".")).join("WARP-Tunnel");
        let _ = fs::create_dir_all(&root);
        let config_path = root.join("settings.toml");
        let settings = fs::read_to_string(&config_path).ok()
            .and_then(|s| toml::from_str(&s).ok()).unwrap_or_default();
        let engine_marker = root.join("engine-active.marker");
        let proxy_backup = root.join("proxy-backup.json");
        let tun_marker = root.join("tun-active.marker");

        #[cfg(windows)]
        {
            if engine_marker.exists() {
                if let Err(e) = platform::recover_engine_process(&engine_marker) {
                    eprintln!("Startup engine recovery warning: {e}");
                }
            }
            if proxy_backup.exists() {
                if let Err(e) = platform::restore_proxy(&proxy_backup) {
                    eprintln!("Startup proxy recovery warning: {e}");
                }
            }
            if tun_marker.exists() {
                if let Err(e) = platform::recover_tun_routes(&tun_marker) {
                    eprintln!("Startup TUN recovery warning: {e}");
                }
            }
        }

        Self {
            settings, state: State::Disconnected, engine: None, tun: None,
            tun_ready: false, active_peer: None, active_settings: None, connect_started: None, probe_pending: false, proxy_ready: false, next_probe_at: None, probe_generation: 0, engine_marker, proxy_backup, tun_marker, config_path, tx, rx,
            logs: vec![
                "WARP-Tunnel — Cloudflare WARP / MASQUE client".into(),
                "Engine: Aether · Transport: MASQUE over HTTP/2".into(),
                "Choose a routing mode and press Connect.".into(),
            ],
            error: None,
            show_about: false,
        }
    }

    fn save(&mut self) {
        match toml::to_string_pretty(&self.settings) {
            Ok(data) => if let Err(e) = fs::write(&self.config_path, data) {
                self.error = Some(format!("Settings could not be saved: {e}"));
            },
            Err(e) => self.error = Some(format!("Settings serialization failed: {e}")),
        }
    }

    fn log(&mut self, line: impl Into<String>) {
        self.logs.push(line.into());
        if self.logs.len() > 1800 { self.logs.drain(0..300); }
    }

    fn start(&mut self) {
        if self.state != State::Disconnected { return; }
        self.error = None;
        if !is_loopback_socket(&self.settings.socks_address) || !is_loopback_socket(&self.settings.http_address) {
            self.error = Some("Both local proxy listeners must use a valid 127.0.0.1 address and port. Do not expose the unauthenticated proxy to your LAN.".into());
            return;
        }
        self.save();

        #[cfg(not(windows))]
        {
            self.error = Some("WARP-Tunnel currently supports Windows 10/11 x64 only.".into());
            return;
        }

        #[cfg(windows)]
        {
            if self.engine_marker.exists() {
                if let Err(e) = platform::recover_engine_process(&self.engine_marker) {
                    self.error = Some(format!("A previous Aether process could not be recovered: {e}"));
                    return;
                }
            }
            if self.proxy_backup.exists() {
                self.error = Some("A previous Windows proxy restore is still pending. Restart WARP-Tunnel as the same Windows user and restore the saved settings before reconnecting.".into());
                return;
            }
            if self.tun_marker.exists() {
                self.error = Some("A previous TUN recovery is still pending. Restart WARP-Tunnel as Administrator to restore the Windows routes before reconnecting.".into());
                return;
            }
            if self.settings.route_mode == "tun" && !platform::is_admin() {
                self.error = Some("True TUN requires Administrator privileges. Restart WARP-Tunnel as Administrator, or select System Proxy.".into());
                return;
            }
            if self.settings.route_mode == "tun" && self.settings.ip_version != "4" {
                self.error = Some("This TUN build currently routes IPv4 only. Select IPv4 for the engine to avoid an IPv6 gateway routing loop.".into());
                return;
            }
            self.active_peer = None;

            let root = std::env::current_exe().ok()
                .and_then(|p| p.parent().map(Path::to_path_buf))
                .unwrap_or_else(|| PathBuf::from("."));
            let engine = root.join("aether.exe");
            if !engine.is_file() {
                self.error = Some(format!("Aether core is missing: {}. Use the bundled Windows release ZIP and keep the engine files beside WARP-Tunnel.exe.", engine.display()));
                return;
            }
            self.active_settings = Some(self.settings.clone());

            let core_protocol = if self.settings.protocol == "mim" { "masque" } else { self.settings.protocol.as_str() };
            let mut cmd = Command::new(&engine);
            cmd.current_dir(&root)
                .env("AETHER_PROTOCOL", core_protocol)
                .env("AETHER_SOCKS", self.settings.socks_address.as_str())
                .env("AETHER_CONFIG", self.config_path.with_file_name("aether.toml"))
                .env("AETHER_SCAN", self.settings.scan.as_str())
                .env("AETHER_IP", self.settings.ip_version.as_str())
                .env("AETHER_NOIZE", self.settings.noize.as_str())
                .env("AETHER_QUICK_RECONNECT", if self.settings.quick_reconnect { "1" } else { "0" })
                .env("AETHER_MASQUE_HTTP2", if self.settings.transport == "h2" { "1" } else { "0" })
                .arg("--http-proxy").arg(self.settings.http_address.as_str())
                .stdout(Stdio::piped()).stderr(Stdio::piped());

            if self.settings.fragment && self.settings.protocol != "wg" && self.settings.transport == "h2" {
                cmd.arg("--fragment");
            }
            match self.settings.protocol.as_str() {
                "wg" => { cmd.arg("--wg"); }
                "gool" => { cmd.arg("--gool"); }
                "mim" => { cmd.arg("--mim"); }
                _ => { cmd.arg("--masque"); }
            }
            if self.settings.transport == "h2" && self.settings.protocol != "wg" {
                cmd.arg("--h2");
            }
            match cmd.spawn() {
                Ok(mut child) => {
                    if let Err(e) = platform::write_engine_marker(child.id(), &engine, &self.engine_marker) {
                        platform::kill_process_tree(&mut child);
                        self.active_settings = None;
                        self.error = Some(e);
                        return;
                    }
                    if let Some(out) = child.stdout.take() {
                        let tx = self.tx.clone();
                        thread::spawn(move || forward(out, tx, "CORE"));
                    }
                    if let Some(err) = child.stderr.take() {
                        let tx = self.tx.clone();
                        thread::spawn(move || forward(err, tx, "CORE-ERR"));
                    }
                    self.log(format!("Starting Aether: {} ({})", self.settings.protocol, self.settings.transport.to_uppercase()));
                    self.log(format!("SOCKS5: {}", self.settings.socks_address));
                    self.log(format!("HTTP proxy: {}", self.settings.http_address));
                    self.state = State::Connecting;
                    self.connect_started = Some(Instant::now());
                    self.probe_pending = false;
                    self.proxy_ready = false;
                    self.probe_generation = self.probe_generation.wrapping_add(1);
                    self.next_probe_at = Some(Instant::now());
                    self.engine = Some(child);
                }
                Err(e) => {
                    self.active_settings = None;
                    self.error = Some(format!("Could not start Aether: {e}"));
                },
            }
        }
    }

    fn stop(&mut self) {
        if self.state == State::Disconnected { return; }
        self.state = State::Disconnecting;
        let active = self.active_settings.take().unwrap_or_else(|| self.settings.clone());
        #[cfg(windows)]
        {
            if active.route_mode == "system-proxy" {
                if let Err(e) = platform::restore_proxy(&self.proxy_backup) {
                    self.log(format!("[RESTORE-WARN] {e}"));
                } else {
                    self.log("[PROXY] Previous Windows proxy settings restored.");
                }
            }
            if self.tun_ready {
                if let Err(e) = platform::stop_tun(&mut self.tun, &self.tun_marker) {
                    self.log(format!("[TUN-RESTORE-WARN] {e}"));
                } else {
                    self.log("[TUN] Routes and virtual adapter configuration reverted.");
                }
            }
            if let Some(mut child) = self.engine.take() {
                platform::kill_process_tree(&mut child);
            }
        }
        self.tun_ready = false;
        self.connect_started = None;
        self.probe_pending = false;
        self.proxy_ready = false;
        self.next_probe_at = None;
        self.probe_generation = self.probe_generation.wrapping_add(1);
        let _ = fs::remove_file(&self.engine_marker);
        self.state = State::Disconnected;
        self.log("Disconnected.");
    }

    fn poll(&mut self) {
        while let Ok(line) = self.rx.try_recv() {
            if let Some(payload) = line.strip_prefix("[PROBE:").and_then(|s| s.strip_suffix(']')) {
                if let Some((generation, result)) = payload.split_once(':') {
                    if generation.parse::<u64>().ok() == Some(self.probe_generation) {
                        if result == "READY" {
                            self.proxy_ready = true;
                            self.probe_pending = false;
                            self.log("[CHECK] A real CONNECT/SOCKS5 request through Aether succeeded.");
                        } else {
                            self.probe_pending = false;
                            self.next_probe_at = Some(Instant::now() + Duration::from_secs(1));
                        }
                    }
                }
                continue;
            }
            let active_protocol = self.active_settings.as_ref()
                .map(|settings| settings.protocol.as_str())
                .unwrap_or(self.settings.protocol.as_str());
            if let Some(peer) = parse_peer_ip(&line, active_protocol) { self.active_peer = Some(peer); }
            self.log(line);
        }

        let exited = match self.engine.as_mut() {
            Some(p) => match p.try_wait() {
                Ok(Some(status)) => Some(format!("Aether exited: {status}")),
                Ok(None) => None,
                Err(e) => Some(format!("Could not inspect Aether process: {e}")),
            },
            None => None,
        };
        if let Some(message) = exited {
            self.engine = None;
            if self.state != State::Disconnecting {
                self.log(message);
                self.stop();
                return;
            }
        }

        if self.state == State::Connected {
            let tun_exited = match self.tun.as_mut() {
                Some(process) => match process.try_wait() {
                    Ok(Some(status)) => Some(format!("tun2socks exited unexpectedly: {status}")),
                    Ok(None) => None,
                    Err(e) => Some(format!("Could not inspect tun2socks process: {e}")),
                },
                None => None,
            };
            if let Some(message) = tun_exited {
                self.log(message);
                self.error = Some("The TUN bridge stopped unexpectedly. Network routes are being restored.".into());
                self.stop();
                return;
            }
        }

        if self.state == State::Connecting {
            if self.connect_started.map(|t| t.elapsed() > Duration::from_secs(120)).unwrap_or(false) {
                self.error = Some("Connection timed out while waiting for Aether to expose a validated local proxy.".into());
                self.log("[TIMEOUT] Aether proxy did not become ready within 120 seconds.");
                self.stop();
                return;
            }
            let active = self.active_settings.clone().unwrap_or_else(|| self.settings.clone());
            if self.proxy_ready {
                #[cfg(windows)]
                {
                    let result = if active.route_mode == "system-proxy" {
                        platform::enable_proxy(&active.http_address, &self.proxy_backup)
                    } else {
                        let exe = std::env::current_exe().ok()
                            .and_then(|p| p.parent().map(|d| d.join("tun2socks.exe")))
                            .unwrap_or_else(|| PathBuf::from("tun2socks.exe"));
                        platform::start_tun(&exe, &active.socks_address, &self.tun_marker, self.active_peer.as_deref())
                            .map(|mut child| {
                                if let Some(out) = child.stdout.take() {
                                    let tx = self.tx.clone();
                                    thread::spawn(move || forward(out, tx, "TUN"));
                                }
                                if let Some(err) = child.stderr.take() {
                                    let tx = self.tx.clone();
                                    thread::spawn(move || forward(err, tx, "TUN-ERR"));
                                }
                                self.tun = Some(child);
                                self.tun_ready = true;
                            })
                    };
                    match result {
                        Ok(()) => {
                            self.state = State::Connected;
                            self.log(if active.route_mode == "tun" {
                                "[TUN] IPv4 traffic routed through Wintun → Aether."
                            } else {
                                "[PROXY] Windows Internet Settings proxy enabled."
                            });
                        }
                        Err(e) => {
                            self.error = Some(e.clone());
                            self.log(format!("[NETWORK-ERROR] {e}"));
                            self.stop();
                        }
                    }
                }
            } else if !self.probe_pending && self.next_probe_at.map(|t| Instant::now() >= t).unwrap_or(true) {
                let endpoint = if active.route_mode == "system-proxy" {
                    active.http_address.clone()
                } else {
                    active.socks_address.clone()
                };
                let is_http = active.route_mode == "system-proxy";
                let tx = self.tx.clone();
                let generation = self.probe_generation;
                self.probe_pending = true;
                thread::spawn(move || {
                    let ready = if is_http { probe_http_proxy(&endpoint) } else { probe_socks5(&endpoint) };
                    let result = if ready { "READY" } else { "WAIT" };
                    let _ = tx.send(format!("[PROBE:{generation}:{result}]"));
                });
            }
        }
    }
}

fn parse_peer_ip(line: &str, protocol: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    let is_relevant = if protocol == "wg" {
        lower.contains("selected wireguard") || lower.contains("wireguard endpoint")
    } else {
        // In nested modes, only the outer MASQUE peer must bypass the TUN.
        // The inner WireGuard/MASQUE peer must remain inside the outer tunnel.
        lower.contains("selected masque gateway") || lower.contains("outer masque peer")
    };
    if !is_relevant { return None; }

    for token in line.split_whitespace() {
        let candidate = token.split('=').last()?.trim_matches(|c: char| {
            !(c.is_ascii_alphanumeric() || c == '.' || c == ':' || c == '[' || c == ']')
        });
        let candidate = candidate.trim_start_matches('[').trim_end_matches(']');
        let host = candidate.rsplit_once(':').map(|(host, _)| host).unwrap_or(candidate);
        if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
            return Some(ip.to_string());
        }
    }
    None
}
fn is_loopback_socket(addr: &str) -> bool {
    addr.parse::<std::net::SocketAddr>().map(|a| a.ip() == std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)).unwrap_or(false)
}

fn probe_http_proxy(addr: &str) -> bool {
    let Ok(socket) = addr.parse::<std::net::SocketAddr>() else { return false; };
    let Ok(mut stream) = TcpStream::connect_timeout(&socket, Duration::from_millis(500)) else { return false; };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let request = b"CONNECT www.cloudflare.com:443 HTTP/1.1\\r\\nHost: www.cloudflare.com:443\\r\\nProxy-Connection: Keep-Alive\\r\\n\\r\\n";
    if stream.write_all(request).is_err() { return false; }
    let mut response = Vec::new();
    let mut chunk = [0u8; 512];
    while response.len() < 8192 {
        let Ok(n) = stream.read(&mut chunk) else { return false; };
        if n == 0 { return false; }
        response.extend_from_slice(&chunk[..n]);
        if response.windows(4).any(|w| w == b"\\r\\n\\r\\n") { break; }
    }
    let first_line = String::from_utf8_lossy(&response)
        .lines().next().unwrap_or("").to_string();
    first_line.starts_with("HTTP/1.1 200") || first_line.starts_with("HTTP/1.0 200")
}

fn probe_socks5(addr: &str) -> bool {
    let Ok(socket) = addr.parse::<std::net::SocketAddr>() else { return false; };
    let Ok(mut stream) = TcpStream::connect_timeout(&socket, Duration::from_millis(500)) else { return false; };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    if stream.write_all(&[0x05, 0x01, 0x00]).is_err() { return false; }
    let mut greeting = [0u8; 2];
    if stream.read_exact(&mut greeting).is_err() || greeting != [0x05, 0x00] { return false; }

    let host = b"www.cloudflare.com";
    let mut request = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
    request.extend_from_slice(host);
    request.extend_from_slice(&443u16.to_be_bytes());
    if stream.write_all(&request).is_err() { return false; }

    let mut header = [0u8; 4];
    if stream.read_exact(&mut header).is_err() || header[0] != 0x05 || header[1] != 0x00 { return false; }
    match header[3] {
        0x01 => { let mut rest = [0u8; 6]; stream.read_exact(&mut rest).is_ok() }
        0x04 => { let mut rest = [0u8; 18]; stream.read_exact(&mut rest).is_ok() }
        0x03 => {
            let mut len = [0u8; 1];
            if stream.read_exact(&mut len).is_err() { return false; }
            let mut rest = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut rest).is_ok()
        }
        _ => false,
    }
}

fn forward<R: std::io::Read>(reader: R, tx: Sender<String>, tag: &'static str) {
    use std::io::{BufRead, BufReader};
    for line in BufReader::new(reader).lines() {
        match line {
            Ok(line) => { let _ = tx.send(format!("[{tag}] {line}")); }
            Err(_) => break,
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll();
        let mut visuals = egui::Visuals::dark();
        visuals.panel_fill = egui::Color32::from_rgb(8, 11, 17);
        visuals.window_fill = egui::Color32::from_rgb(14, 19, 29);
        visuals.extreme_bg_color = egui::Color32::from_rgb(5, 8, 13);
        visuals.widgets.inactive.bg_fill = egui::Color32::from_rgb(24, 32, 45);
        visuals.widgets.hovered.bg_fill = egui::Color32::from_rgb(35, 49, 66);
        visuals.widgets.active.bg_fill = egui::Color32::from_rgb(0, 105, 83);
        ctx.set_visuals(visuals);
        if self.settings.protocol == "wg" && self.settings.noize == "firewall" {
            self.settings.noize = "balanced".into();
        } else if self.settings.protocol != "wg" && self.settings.noize == "balanced" {
            self.settings.noize = "firewall".into();
        }
        ctx.request_repaint_after(Duration::from_millis(300));

        egui::TopBottomPanel::top("top").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading("WARP-Tunnel");
                ui.separator();
                if ui.button("About / License").clicked() { self.show_about = true; }
                let (color, text) = match self.state {
                    State::Disconnected => (egui::Color32::GRAY, "DISCONNECTED"),
                    State::Connecting => (egui::Color32::YELLOW, "CONNECTING"),
                    State::Connected => (egui::Color32::from_rgb(0, 230, 118), "CONNECTED"),
                    State::Disconnecting => (egui::Color32::YELLOW, "DISCONNECTING"),
                };
                ui.colored_label(color, text);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label("Cloudflare WARP · MASQUE");
                });
            });
        });

        egui::CentralPanel::default().show(ctx, |ui| {
            if let Some(error) = self.error.clone() {
                ui.colored_label(egui::Color32::LIGHT_RED, error);
                ui.add_space(6.0);
            }
            ui.horizontal(|ui| {
                ui.label("Active gateway");
                ui.monospace(self.active_peer.as_deref().unwrap_or("Waiting for Aether scan…"));
                ui.separator();
                ui.label(if self.settings.route_mode == "tun" { "IPv4 · Wintun" } else { "WinINET proxy" });
            });
            ui.add_space(8.0);
            ui.columns(2, |cols| {
                cols[0].group(|ui| {
                    ui.heading("Tunnel configuration");
                    ui.add_space(8.0);
                    ui.label("Protocol");
                    egui::ComboBox::from_id_salt("protocol")
                        .selected_text(&self.settings.protocol)
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut self.settings.protocol, "masque".into(), "Cloudflare WARP · MASQUE");
                            ui.selectable_value(&mut self.settings.protocol, "wg".into(), "WireGuard");
                            ui.selectable_value(&mut self.settings.protocol, "gool".into(), "WireGuard over MASQUE");
                            ui.selectable_value(&mut self.settings.protocol, "mim".into(), "MASQUE-in-MASQUE");
                        });
                    ui.label("MASQUE carrier");
                    egui::ComboBox::from_id_salt("transport")
                        .selected_text(if self.settings.transport == "h2" { "HTTP/2 · TCP 443" } else { "HTTP/3 · QUIC" })
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut self.settings.transport, "h2".into(), "HTTP/2 · TCP 443");
                            ui.selectable_value(&mut self.settings.transport, "h3".into(), "HTTP/3 · QUIC");
                        });
                    ui.label("Gateway scan");
                    egui::ComboBox::from_id_salt("scan")
                        .selected_text(&self.settings.scan)
                        .show_ui(ui, |ui| {
                            for v in ["turbo", "balanced", "thorough", "stealth", "ironclad"] {
                                ui.selectable_value(&mut self.settings.scan, v.into(), v);
                            }
                        });
                    ui.label("IP version");
                    egui::ComboBox::from_id_salt("ip")
                        .selected_text(&self.settings.ip_version)
                        .show_ui(ui, |ui| {
                            for (v, label) in [("4", "IPv4"), ("6", "IPv6"), ("dual", "Dual stack")] {
                                ui.selectable_value(&mut self.settings.ip_version, v.into(), label);
                            }
                        });
                    ui.label("Obfuscation profile");
                    egui::ComboBox::from_id_salt("noize")
                        .selected_text(&self.settings.noize)
                        .show_ui(ui, |ui| {
                            let profiles: &[&str] = if self.settings.protocol == "wg" {
                                &["balanced", "aggressive", "light", "off"]
                            } else {
                                &["firewall", "gfw", "off"]
                            };
                            for v in profiles {
                                ui.selectable_value(&mut self.settings.noize, (*v).into(), *v);
                            }
                        });
                    ui.checkbox(&mut self.settings.fragment, "Fragment TLS ClientHello (H2)");
                    ui.checkbox(&mut self.settings.quick_reconnect, "Quick reconnect to last working edge");
                });
                cols[1].group(|ui| {
                    ui.heading("Routing mode");
                    ui.add_space(8.0);
                    ui.radio_value(&mut self.settings.route_mode, "tun".into(), "True TUN · Wintun");
                    ui.radio_value(&mut self.settings.route_mode, "system-proxy".into(), "Windows System Proxy");
                    ui.add_space(8.0);
                    ui.label("SOCKS5 endpoint (internal)");
                    ui.text_edit_singleline(&mut self.settings.socks_address);
                    ui.label("HTTP proxy (WinINET)");
                    ui.text_edit_singleline(&mut self.settings.http_address);
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if ui.add_enabled(self.state == State::Disconnected,
                            egui::Button::new("Connect").fill(egui::Color32::from_rgb(0, 125, 85))).clicked() {
                            self.start();
                        }
                        if ui.add_enabled(self.state != State::Disconnected, egui::Button::new("Disconnect")).clicked() {
                            self.stop();
                        }
                    });
                    if ui.button("Save settings").clicked() { self.save(); }
                    if ui.button("Copy SOCKS5 URI").clicked() {
                        ctx.copy_text(format!("socks5h://{}", self.settings.socks_address));
                    }
                    ui.add_space(8.0);
                    ui.separator();
                    ui.label("True TUN requires Administrator rights.");
                    ui.label("Current TUN implementation routes IPv4; IPv6 leak protection is not yet enabled.");
                    ui.label("System Proxy affects Windows/WinINET-aware applications.");
                });
            });

            ui.add_space(12.0);
            ui.horizontal(|ui| {
                ui.heading("Diagnostics");
                if ui.button("Copy").clicked() { ctx.copy_text(self.logs.join("\n")); }
                if ui.button("Clear").clicked() { self.logs.clear(); }
            });
            egui::ScrollArea::vertical().stick_to_bottom(true).max_height(260.0)
                .show(ui, |ui| { for line in &self.logs { ui.monospace(line); } });
        });

        if self.show_about {
            egui::Window::new("About / License")
                .open(&mut self.show_about)
                .resizable(false)
                .show(ctx, |ui| {
                    ui.heading("WARP-Tunnel");
                    ui.label("Windows client for Cloudflare WARP using the Aether tunnel engine.");
                    ui.label("Copyright © 2026 WARP-Tunnel contributors.");
                    ui.separator();
                    ui.label("License: GNU Affero General Public License v3.0 only (AGPL-3.0-only).");
                    ui.label("This program is distributed WITHOUT ANY WARRANTY.");
                    ui.hyperlink_to("View WARP-Tunnel source", "https://github.com/ad2004teaster-cmyk/WARP-Tunnel");
                    ui.label("Bundled third-party components and their licenses are listed in THIRD-PARTY-NOTICES.md.");
                });
        }

        egui::TopBottomPanel::bottom("bottom").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label("Aether engine · Wintun · tun2socks");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label("WARP-Tunnel 0.2.0");
                });
            });
        });
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) { self.stop(); }
}

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1040.0, 790.0])
            .with_min_inner_size([840.0, 650.0])
            .with_title("WARP-Tunnel"),
        ..Default::default()
    };
    eframe::run_native("WARP-Tunnel", options, Box::new(|_cc| Ok(Box::new(App::new()))))
}
