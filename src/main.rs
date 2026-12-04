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
use std::os::windows::process::CommandExt;
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x08000000;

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
    runtime_dir: PathBuf,
    tx: Sender<String>,
    rx: Receiver<String>,
    logs: Vec<String>,
    error: Option<String>,
    show_about: bool,
    auto_connect: bool,
}

impl App {
    fn new() -> Self {
        let (tx, rx) = mpsc::channel();
        // Engine payloads are embedded in this executable and staged only in the OS temp area.
        // User settings remain memory-only.
        let root = std::env::temp_dir().join("WARP-Tunnel-runtime");
        let mut runtime_error = fs::create_dir_all(&root)
            .err().map(|e| format!("Cannot prepare temporary runtime directory: {e}"));
        let config_path = root.join("aether.toml");
        let settings: Settings = Settings::default();
        let engine_marker = root.join("engine-active.marker");
        let proxy_backup = root.join("proxy-backup.json");
        let tun_marker = root.join("tun-active.marker");
        // Recover an interrupted session before replacing any executable payloads.
        #[cfg(windows)]
        {
            if engine_marker.exists() {
                if let Err(e) = platform::recover_engine_process(&engine_marker) {
                    runtime_error = Some(format!("Startup engine recovery warning: {e}"));
                }
            }
            if tun_marker.exists() {
                if let Err(e) = platform::recover_tun_routes(&tun_marker) {
                    runtime_error = Some(format!("Startup TUN recovery warning: {e}"));
                }
            }
        }
        if runtime_error.is_none() {
            for (name, payload) in [
                ("aether.exe", include_bytes!("../dist/aether.exe").as_slice()),
                ("tun2socks.exe", include_bytes!("../dist/tun2socks.exe").as_slice()),
                ("wintun.dll", include_bytes!("../dist/wintun.dll").as_slice()),
            ] {
                if let Err(e) = fs::write(root.join(name), payload) {
                    runtime_error = Some(format!("Cannot unpack embedded component {name}: {e}"));
                    break;
                }
            }
        }

        Self {
            settings, state: State::Disconnected, engine: None, tun: None,
            tun_ready: false, active_peer: None, active_settings: None, connect_started: None, probe_pending: false, proxy_ready: false, next_probe_at: None, probe_generation: 0, engine_marker, proxy_backup, tun_marker, config_path, runtime_dir: root, tx, rx,
            logs: vec![
                "WARP-Tunnel — Cloudflare WARP / MASQUE client".into(),
                "Engine: Aether · Transport: MASQUE over HTTP/2".into(),
                "Choose a routing mode and press Connect.".into(),
            ],
            error: runtime_error,
            show_about: false,
            auto_connect: std::env::args().any(|arg| arg == "--auto-connect"),
        }
    }

    fn save(&mut self) {
        // No persistent settings file: configuration is intentionally memory-only.
        self.log("Settings are kept in memory and will reset when the application closes.");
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
            if self.tun_marker.exists() {
                self.error = Some("A previous TUN recovery is still pending. Restart WARP-Tunnel as Administrator to restore the Windows routes before reconnecting.".into());
                return;
            }
            if !platform::is_admin() {
                match platform::launch_elevated() {
                    Ok(()) => std::process::exit(0),
                    Err(e) => {
                        self.error = Some(format!("Windows needs your approval to enable device-wide TUN. {e}"));
                        return;
                    }
                }
            }
            if self.settings.route_mode == "tun" && self.settings.ip_version != "4" {
                self.error = Some("This TUN build currently routes IPv4 only. Select IPv4 for the engine to avoid an IPv6 gateway routing loop.".into());
                return;
            }
            self.active_peer = None;

            let root = self.runtime_dir.clone();
            let engine = root.join("aether.exe");
            if !engine.is_file() {
                self.error = Some(format!("Aether core is missing: {}. Use the bundled Windows release ZIP and keep the engine files beside WARP-Tunnel.exe.", engine.display()));
                return;
            }
            self.active_settings = Some(self.settings.clone());

            let core_protocol = if self.settings.protocol == "mim" { "masque" } else { self.settings.protocol.as_str() };
            let mut cmd = Command::new(&engine);
            #[cfg(windows)]
            cmd.creation_flags(CREATE_NO_WINDOW);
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
                    let exe = self.runtime_dir.join("tun2socks.exe");
                    let result = platform::start_tun(&exe, &active.socks_address, &self.tun_marker, self.active_peer.as_deref())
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
                        });
                    match result {
                        Ok(()) => {
                            self.state = State::Connected;
                            self.log("[TUN] Device IPv4 default route is active through Wintun → Aether.");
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
 fn update(&mut self, ctx:&egui::Context, _frame:&mut eframe::Frame) {
  self.poll();
  if self.auto_connect { self.auto_connect=false; self.start(); }
  ctx.request_repaint_after(Duration::from_millis(250));
  let mut v=egui::Visuals::dark();
  v.panel_fill=egui::Color32::from_rgb(12,18,29);
  v.window_fill=egui::Color32::from_rgb(20,29,44);
  v.extreme_bg_color=egui::Color32::from_rgb(8,13,22);
  v.widgets.inactive.bg_fill=egui::Color32::from_rgb(29,42,59);
  v.widgets.hovered.bg_fill=egui::Color32::from_rgb(43,62,82);
  v.widgets.active.bg_fill=egui::Color32::from_rgb(12,145,146);
  v.override_text_color=Some(egui::Color32::from_rgb(232,240,248));
  ctx.set_visuals(v);
  let bg=egui::Color32::from_rgb(12,18,29);
  let panel=egui::Color32::from_rgb(20,29,44);
  let inner=egui::Color32::from_rgb(26,39,57);
  let accent=egui::Color32::from_rgb(46,218,195);
  let muted=egui::Color32::from_rgb(139,158,180);
  let green=egui::Color32::from_rgb(78,220,160);
  let amber=egui::Color32::from_rgb(248,190,91);
  let card=|fill|egui::Frame::new().fill(fill).stroke(egui::Stroke::new(1.0,egui::Color32::from_rgb(40,57,77))).corner_radius(egui::CornerRadius::same(20)).inner_margin(egui::Margin::same(20));
  egui::TopBottomPanel::top("topbar").exact_height(72.0).show(ctx,|ui|{
   ui.add_space(7.0);ui.horizontal(|ui|{
    ui.add_space(12.0);ui.label(egui::RichText::new("◈").size(30.0).color(accent).strong());
    ui.vertical(|ui|{ui.label(egui::RichText::new("WARP").size(20.0).strong());ui.label(egui::RichText::new("T U N N E L").size(9.0).color(muted).strong());});
    ui.separator();ui.label(egui::RichText::new("SECURE NETWORK").size(10.0).color(muted).strong());
    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center),|ui|{
     if ui.small_button("Diagnostics").clicked(){self.show_about=true;}
     let (c,s)=match self.state{State::Disconnected=>(muted,"OFFLINE"),State::Connecting=>(amber,"CONNECTING"),State::Connected=>(green,"PROTECTED"),State::Disconnecting=>(amber,"STOPPING")};
     ui.colored_label(c,egui::RichText::new(format!("●  {s}")).strong().size(11.0));ui.add_space(12.0);
    });
   });
  });
  egui::CentralPanel::default().frame(egui::Frame::new().fill(bg).inner_margin(egui::Margin::same(24))).show(ctx,|ui|{
   ui.horizontal(|ui|{
    ui.vertical(|ui|{ui.label(egui::RichText::new("YOUR PRIVATE NETWORK").size(10.0).color(accent).strong());ui.heading(egui::RichText::new("Connection overview").size(25.0));ui.label(egui::RichText::new("One tap. Your entire IPv4 connection through WARP.").size(12.0).color(muted));});
    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center),|ui|{ui.label(egui::RichText::new("●  IPV4 ONLY").size(10.0).color(accent).strong());});
   });
   ui.add_space(20.0);
   if let Some(e)=self.error.clone(){egui::Frame::new().fill(egui::Color32::from_rgb(58,32,40)).stroke(egui::Stroke::new(1.0,egui::Color32::from_rgb(117,58,69))).corner_radius(12).inner_margin(12).show(ui,|ui|{ui.colored_label(egui::Color32::from_rgb(255,190,196),e);});ui.add_space(12.0);}
   ui.columns(2,|c|{
    card(panel).show(&mut c[0],|ui|{
     ui.set_min_height(330.0);
     ui.horizontal(|ui|{ui.label(egui::RichText::new("WARP+ TUNNEL").size(11.0).color(accent).strong());ui.with_layout(egui::Layout::right_to_left(egui::Align::Center),|ui|{ui.label(egui::RichText::new("DEFAULT PROFILE").size(9.0).color(muted).strong());});});
     ui.add_space(15.0);
     ui.vertical_centered(|ui|{
      let (r,response)=ui.allocate_exact_size(egui::vec2(220.0,220.0),egui::Sense::click());
      let p=ui.painter();let center=r.center();
      let connected=self.state==State::Connected;let connecting=self.state==State::Connecting;
      let ring=if connected{green}else if connecting{amber}else{egui::Color32::from_rgb(50,78,94)};
      p.circle_stroke(center,88.0,egui::Stroke::new(2.0,ring));p.circle_stroke(center,99.0,egui::Stroke::new(1.0,egui::Color32::from_rgb(36,52,72)));
      for i in 0..60{let a=i as f32*std::f32::consts::TAU/60.0;let x=center+egui::vec2(a.cos(),a.sin())*103.0;let y=center+egui::vec2(a.cos(),a.sin())*if i%5==0{111.0}else{106.0};p.line_segment([x,y],egui::Stroke::new(1.0,egui::Color32::from_rgb(66,88,108)));}
      p.circle_filled(center,69.0,if connected{egui::Color32::from_rgb(23,119,106)}else{egui::Color32::from_rgb(12,139,147)});
      p.circle_stroke(center,69.0,egui::Stroke::new(1.0,accent));
      p.text(center+egui::vec2(0.0,-12.0),egui::Align2::CENTER_CENTER,"⏻",egui::FontId::proportional(38.0),egui::Color32::WHITE);
      let action=match self.state{State::Connected=>"DISCONNECT",State::Connecting=>"CONNECTING",State::Disconnecting=>"STOPPING",State::Disconnected=>"CONNECT"};
      p.text(center+egui::vec2(0.0,28.0),egui::Align2::CENTER_CENTER,action,egui::FontId::proportional(11.0),egui::Color32::WHITE);
      if response.clicked(){match self.state{State::Disconnected=>self.start(),State::Connected=>self.stop(),_=>{}}}
      ui.add_space(7.0);
      let (sc,st,sub)=match self.state{State::Disconnected=>(muted,"Not connected","Your connection is not protected"),State::Connecting=>(amber,"Establishing tunnel","Validating the WARP connection"),State::Connected=>(green,"Tunnel is active","Device IPv4 traffic is routed through WARP"),State::Disconnecting=>(amber,"Disconnecting","Restoring your network routes")};
      ui.colored_label(sc,egui::RichText::new(st).size(19.0).strong());ui.label(egui::RichText::new(sub).size(10.0).color(muted));
     });
    });
    card(panel).show(&mut c[1],|ui|{
     ui.set_min_height(330.0);ui.label(egui::RichText::new("LIVE SESSION").size(10.0).color(accent).strong());ui.add_space(13.0);
     let n=self.connect_started.map(|t|t.elapsed().as_secs()).unwrap_or(0);let duration=format!("{:02}:{:02}:{:02}",n/3600,(n/60)%60,n%60);
     for (label,value) in [("SESSION TIME",duration.as_str()),("NETWORK MODE","Full-device TUN"),("IP FAMILY","IPv4"),("TUNNEL ENGINE","Aether · MASQUE"),("VIRTUAL ADAPTER","Wintun")]{
      egui::Frame::new().fill(inner).corner_radius(11).inner_margin(12).show(ui,|ui|{ui.horizontal(|ui|{ui.label(egui::RichText::new(label).size(9.0).color(muted).strong());ui.with_layout(egui::Layout::right_to_left(egui::Align::Center),|ui|{ui.label(egui::RichText::new(value).size(12.0).strong());});});});ui.add_space(8.0);
     }
     ui.label(egui::RichText::new("GATEWAY").size(9.0).color(muted));ui.monospace(self.active_peer.as_deref().unwrap_or("Awaiting endpoint discovery"));
    });
   });
   ui.add_space(15.0);
   card(panel).show(ui,|ui|{
    ui.horizontal(|ui|{ui.vertical(|ui|{ui.label(egui::RichText::new("TUNNEL CONFIGURATION").size(10.0).color(accent).strong());ui.label(egui::RichText::new("Session-only settings · cleared when the app closes").size(11.0).color(muted));});ui.with_layout(egui::Layout::right_to_left(egui::Align::Center),|ui|{if ui.button("Apply settings").clicked(){self.save();}});});
    egui::CollapsingHeader::new("Advanced engine options").default_open(false).show(ui,|ui|{
     ui.columns(3,|c|{
      c[0].label("Protocol");egui::ComboBox::from_id_salt("protocol").selected_text(&self.settings.protocol).show_ui(&mut c[0],|ui|{for(v,l)in[("masque","MASQUE"),("wg","WireGuard"),("gool","Gool"),("mim","MIM")]{ui.selectable_value(&mut self.settings.protocol,v.into(),l);}});
      c[1].label("Transport");egui::ComboBox::from_id_salt("transport").selected_text(&self.settings.transport).show_ui(&mut c[1],|ui|{ui.selectable_value(&mut self.settings.transport,"h2".into(),"HTTP/2");ui.selectable_value(&mut self.settings.transport,"h3".into(),"HTTP/3");});
      c[2].label("Endpoint scan");egui::ComboBox::from_id_salt("scan").selected_text(&self.settings.scan).show_ui(&mut c[2],|ui|{for x in["turbo","balanced","thorough","stealth","ironclad"]{ui.selectable_value(&mut self.settings.scan,x.into(),x);}});
     });
     ui.horizontal(|ui|{ui.checkbox(&mut self.settings.fragment,"Packet fragmentation");ui.checkbox(&mut self.settings.quick_reconnect,"Quick reconnect");ui.label(egui::RichText::new("IPv4 locked").color(accent));});
    });
   });
   ui.add_space(10.0);ui.horizontal(|ui|{ui.label(egui::RichText::new("WARP-TUNNEL  •  PRIVATE BY DESIGN").size(9.0).color(muted).strong());ui.with_layout(egui::Layout::right_to_left(egui::Align::Center),|ui|{if ui.small_button("View logs").clicked(){self.show_about=true;}});});
  });
  if self.show_about{egui::Window::new("WARP-Tunnel diagnostics").open(&mut self.show_about).resizable(true).show(ctx,|ui|{ui.label("Aether tunnel engine · Wintun · tun2socks");ui.hyperlink_to("Project source","https://github.com/ad2004teaster-cmyk/WARP-Tunnel");if ui.button("Copy diagnostics").clicked(){ctx.copy_text(self.logs.join("\n"));}egui::ScrollArea::vertical().max_height(360.0).show(ui,|ui|{for l in &self.logs{ui.monospace(l);}});});}
 }
 fn on_exit(&mut self,_gl:Option<&eframe::glow::Context>){
  self.stop();
  // Best-effort removal of unpacked engine payloads after route rollback.
  if !self.engine_marker.exists() && !self.tun_marker.exists() {
   let _ = fs::remove_dir_all(&self.runtime_dir);
  }
 }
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
