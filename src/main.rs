#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use eframe::egui;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{BufRead, BufReader},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::mpsc::{self, Receiver, Sender},
    thread,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
struct Settings {
    engine_path: String,
    protocol: String,
    scan: String,
    ip_mode: String,
    noize: String,
    socks_address: String,
    http2: bool,
    quick_reconnect: bool,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            engine_path: String::new(),
            protocol: "masque".into(),
            scan: "balanced".into(),
            ip_mode: "v4".into(),
            noize: "firewall".into(),
            socks_address: "127.0.0.1:1819".into(),
            http2: false,
            quick_reconnect: true,
        }
    }
}

struct WarpTunnelApp {
    settings: Settings,
    child: Option<Child>,
    tx: Sender<String>,
    rx: Receiver<String>,
    logs: Vec<String>,
    error: Option<String>,
    config_path: PathBuf,
}

impl WarpTunnelApp {
    fn new() -> Self {
        let (tx, rx) = mpsc::channel();
        let config_dir = dirs::config_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("WARP-Tunnel");
        let _ = fs::create_dir_all(&config_dir);
        let config_path = config_dir.join("settings.toml");
        let settings = fs::read_to_string(&config_path)
            .ok()
            .and_then(|s| toml::from_str(&s).ok())
            .unwrap_or_default();

        Self {
            settings, child: None, tx, rx,
            logs: vec!["WARP-Tunnel is ready.".into(),
                       "Select the Aether executable, then press Connect.".into()],
            error: None, config_path,
        }
    }

    fn save_settings(&mut self) {
        match toml::to_string_pretty(&self.settings) {
            Ok(contents) => {
                if let Some(parent) = self.config_path.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                if let Err(e) = fs::write(&self.config_path, contents) {
                    self.error = Some(format!("Could not save settings: {e}"));
                }
            }
            Err(e) => self.error = Some(format!("Could not serialize settings: {e}")),
        }
    }

    fn is_running(&self) -> bool { self.child.is_some() }

    fn start(&mut self) {
        self.error = None;
        if self.child.is_some() { return; }
        let engine = PathBuf::from(self.settings.engine_path.trim());
        if !engine.is_file() {
            self.error = Some("Aether executable not found. Enter the full path to aether.exe.".into());
            return;
        }
        if !self.settings.socks_address.starts_with("127.0.0.1:") {
            self.error = Some("For safety, SOCKS5 must bind to 127.0.0.1.".into());
            return;
        }

        self.save_settings();
        let mut args = vec![
            "--protocol".to_string(), self.settings.protocol.clone(),
            "--scan".to_string(), self.settings.scan.clone(),
            "--ip".to_string(), self.settings.ip_mode.clone(),
            "--noize".to_string(), self.settings.noize.clone(),
            "--bind".to_string(), self.settings.socks_address.clone(),
        ];
        if self.settings.http2 && self.settings.protocol != "wg" { args.push("--h2".into()); }
        if self.settings.quick_reconnect { args.push("--quick-reconnect".into()); }
        else { args.push("--no-quick-reconnect".into()); }

        let data_dir = self.config_path.parent().unwrap_or(Path::new("."));
        let mut command = Command::new(&engine);
        command.args(&args)
            .current_dir(engine.parent().unwrap_or(Path::new(".")))
            .env("AETHER_CONFIG", data_dir.join("aether.toml"))
            .env("AETHER_SOCKS", &self.settings.socks_address)
            .stdout(Stdio::piped()).stderr(Stdio::piped());

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x08000000);
        }

        match command.spawn() {
            Ok(mut child) => {
                if let Some(stdout) = child.stdout.take() {
                    let tx = self.tx.clone();
                    thread::spawn(move || forward_output(stdout, tx, "OUT"));
                }
                if let Some(stderr) = child.stderr.take() {
                    let tx = self.tx.clone();
                    thread::spawn(move || forward_output(stderr, tx, "ERR"));
                }
                self.logs.push(format!("Starting Aether: {}", args.join(" ")));
                self.logs.push(format!("Local SOCKS5: {}", self.settings.socks_address));
                self.child = Some(child);
            }
            Err(e) => self.error = Some(format!("Could not start Aether: {e}")),
        }
    }

    fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            match child.kill() {
                Ok(()) => self.logs.push("Stop signal sent to Aether.".into()),
                Err(e) => self.logs.push(format!("Could not stop Aether cleanly: {e}")),
            }
            let _ = child.wait();
        }
    }

    fn poll(&mut self) {
        while let Ok(line) = self.rx.try_recv() {
            self.logs.push(line);
            if self.logs.len() > 1500 { self.logs.drain(0..250); }
        }
        let exited = match self.child.as_mut() {
            Some(child) => match child.try_wait() {
                Ok(Some(status)) => Some(format!("Aether exited with status: {status}")),
                Ok(None) => None,
                Err(e) => Some(format!("Could not read Aether process status: {e}")),
            },
            None => None,
        };
        if let Some(message) = exited {
            self.child = None;
            self.logs.push(message);
        }
    }
}

fn forward_output<R: std::io::Read>(reader: R, tx: Sender<String>, prefix: &'static str) {
    for line in BufReader::new(reader).lines() {
        match line {
            Ok(line) => { let _ = tx.send(format!("[{prefix}] {line}")); }
            Err(_) => break,
        }
    }
}

fn protocol_label(value: &str) -> &'static str {
    match value {
        "wg" => "WireGuard",
        "gool" => "WireGuard over MASQUE",
        "mim" => "MASQUE in MASQUE",
        _ => "MASQUE (recommended)",
    }
}

impl eframe::App for WarpTunnelApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll();
        ctx.request_repaint_after(std::time::Duration::from_millis(400));

        egui::TopBottomPanel::top("header").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading("WARP-Tunnel");
                ui.separator();
                if self.is_running() {
                    ui.colored_label(egui::Color32::from_rgb(70, 190, 120), "ENGINE RUNNING");
                } else {
                    ui.colored_label(egui::Color32::GRAY, "DISCONNECTED");
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label("Windows desktop client");
                });
            });
        });

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.add_space(6.0);
            if let Some(error) = self.error.clone() {
                ui.colored_label(egui::Color32::LIGHT_RED, error);
                ui.add_space(6.0);
            }

            ui.columns(2, |columns| {
                columns[0].group(|ui| {
                    ui.heading("Connection");
                    ui.add_space(5.0);
                    ui.label("Aether executable");
                    ui.add_enabled_ui(!self.is_running(), |ui| {
                        ui.text_edit_singleline(&mut self.settings.engine_path);
                    });
                    ui.label("Example: C:\\WARP-Tunnel\\engine\\aether.exe");
                    ui.add_space(8.0);

                    ui.label("Protocol");
                    egui::ComboBox::from_id_salt("protocol")
                        .selected_text(protocol_label(&self.settings.protocol))
                        .show_ui(ui, |ui| {
                            for (value, label) in [
                                ("masque", "MASQUE (recommended)"), ("wg", "WireGuard"),
                                ("gool", "WireGuard over MASQUE"), ("mim", "MASQUE in MASQUE"),
                            ] {
                                ui.selectable_value(&mut self.settings.protocol, value.into(), label);
                            }
                        });

                    ui.label("Scan mode");
                    egui::ComboBox::from_id_salt("scan")
                        .selected_text(&self.settings.scan)
                        .show_ui(ui, |ui| {
                            for value in ["turbo", "balanced", "thorough", "verified", "ironclad"] {
                                ui.selectable_value(&mut self.settings.scan, value.into(), value);
                            }
                        });

                    ui.label("IP version");
                    egui::ComboBox::from_id_salt("ip")
                        .selected_text(&self.settings.ip_mode)
                        .show_ui(ui, |ui| {
                            for (value, label) in [("v4", "IPv4"), ("v6", "IPv6"), ("both", "Dual stack")] {
                                ui.selectable_value(&mut self.settings.ip_mode, value.into(), label);
                            }
                        });

                    ui.label("Obfuscation profile");
                    egui::ComboBox::from_id_salt("noize")
                        .selected_text(&self.settings.noize)
                        .show_ui(ui, |ui| {
                            for value in ["firewall", "balanced", "gfw", "aggressive", "light", "off"] {
                                ui.selectable_value(&mut self.settings.noize, value.into(), value);
                            }
                        });

                    ui.add_enabled_ui(self.settings.protocol != "wg", |ui| {
                        ui.checkbox(&mut self.settings.http2, "Use HTTP/2 instead of HTTP/3");
                    });
                    ui.checkbox(&mut self.settings.quick_reconnect, "Reconnect to last working gateway");
                });

                columns[1].group(|ui| {
                    ui.heading("Local proxy");
                    ui.label("SOCKS5 address");
                    ui.add_enabled_ui(!self.is_running(), |ui| {
                        ui.text_edit_singleline(&mut self.settings.socks_address);
                    });
                    ui.label("Keep this bound to 127.0.0.1; it has no authentication.");
                    ui.add_space(12.0);

                    ui.horizontal(|ui| {
                        let connect = egui::Button::new("Connect")
                            .fill(egui::Color32::from_rgb(30, 125, 90));
                        if ui.add_enabled(!self.is_running(), connect).clicked() { self.start(); }
                        if ui.add_enabled(self.is_running(), egui::Button::new("Disconnect")).clicked() {
                            self.stop();
                        }
                    });
                    if ui.button("Copy SOCKS5 address").clicked() {
                        ctx.copy_text(format!("socks5h://{}", self.settings.socks_address));
                    }
                    if ui.button("Save settings").clicked() { self.save_settings(); }
                    ui.add_space(12.0);
                    ui.separator();
                    ui.label("Windows system proxy is not changed automatically.");
                    ui.label("Configure individual apps to use the SOCKS5 address.");
                });
            });

            ui.add_space(10.0);
            ui.horizontal(|ui| {
                ui.heading("Engine logs");
                if ui.button("Clear").clicked() { self.logs.clear(); }
                if ui.button("Copy logs").clicked() { ctx.copy_text(self.logs.join("\n")); }
            });
            egui::ScrollArea::vertical().stick_to_bottom(true).max_height(260.0)
                .auto_shrink([false, false]).show(ui, |ui| {
                    for line in &self.logs { ui.monospace(line); }
                });
        });

        egui::TopBottomPanel::bottom("footer").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label("Aether is a separate engine. Install its official Windows build before connecting.");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label("WARP-Tunnel 0.1.0");
                });
            });
        });
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) { self.stop(); }
}

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1050.0, 760.0])
            .with_min_inner_size([800.0, 600.0])
            .with_title("WARP-Tunnel"),
        ..Default::default()
    };
    eframe::run_native("WARP-Tunnel", options, Box::new(|_cc| Ok(Box::new(WarpTunnelApp::new()))))
}
