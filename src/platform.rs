use serde::{Deserialize, Serialize};
use std::{
    fs,
    net::Ipv4Addr,
    path::Path,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use winreg::{enums::HKEY_CURRENT_USER, RegKey};
use std::os::windows::process::CommandExt;
use std::os::windows::ffi::OsStrExt;
use std::ffi::{OsStr, c_void};

const CREATE_NO_WINDOW: u32 = 0x08000000;

fn hidden_command<P: AsRef<OsStr>>(program: P) -> Command {
    let mut command = Command::new(program);
    command.creation_flags(CREATE_NO_WINDOW);
    command
}

const INTERNET_SETTINGS: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
const TUN_NAME: &str = "wintun";
const TUN_ADDRESS: &str = "10.0.85.2";
const TUN_MASK: &str = "255.255.255.0";
const TUN_GATEWAY: &str = "10.0.85.2";

#[derive(Debug, Serialize, Deserialize)]
struct ProxySnapshot {
    proxy_enable: Option<u32>,
    proxy_server: Option<String>,
    proxy_override: Option<String>,
    auto_config_url: Option<String>,
    managed_proxy_server: String,
    managed_proxy_override: String,
}

#[derive(Debug, Clone)]
struct PhysicalRoute {
    gateway: Ipv4Addr,
    if_index: u32,
    interface_name: String,
}

fn is_loopback_socket(value: &str) -> bool {
    value.parse::<std::net::SocketAddr>().map(|a| a.ip() == std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)).unwrap_or(false)
}


#[derive(Debug, Serialize, Deserialize)]
struct ProcessMarker {
    pid: u32,
    executable: String,
}

pub fn write_engine_marker(pid: u32, executable: &Path, marker: &Path) -> Result<(), String> {
    let record = ProcessMarker {
        pid,
        executable: executable.canonicalize().unwrap_or_else(|_| executable.to_path_buf()).to_string_lossy().to_string(),
    };
    let bytes = serde_json::to_vec(&record).map_err(|e| e.to_string())?;
    fs::write(marker, bytes).map_err(|e| format!("Could not write engine recovery marker: {e}"))
}

pub fn recover_engine_process(marker: &Path) -> Result<(), String> {
    if !marker.exists() { return Ok(()); }
    let bytes = fs::read(marker).map_err(|e| format!("Cannot read engine recovery marker: {e}"))?;
    let record: ProcessMarker = serde_json::from_slice(&bytes)
        .map_err(|e| format!("Engine recovery marker is invalid: {e}"))?;
    let escaped = record.executable.replace("'", "''");
    let script = format!(
        "$p = Get-CimInstance Win32_Process -Filter 'ProcessId = {}' -ErrorAction SilentlyContinue; if ($p -and $p.ExecutablePath -eq '{}') {{ Stop-Process -Id {} -Force -ErrorAction SilentlyContinue }}",
        record.pid, escaped, record.pid
    );
    powershell(&script)?;
    fs::remove_file(marker).map_err(|e| format!("Recovered engine process, but marker cleanup failed: {e}"))?;
    Ok(())
}

#[link(name = "shell32")]
extern "system" {
    fn IsUserAnAdmin() -> i32;
}

pub fn is_admin() -> bool {
    unsafe { IsUserAnAdmin() != 0 }
}

#[link(name = "shell32")]
extern "system" {
    fn ShellExecuteW(hwnd: *mut c_void, operation: *const u16, file: *const u16,
        parameters: *const u16, directory: *const u16, show_cmd: i32) -> *mut c_void;
}

pub fn launch_elevated() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("Cannot locate application: {e}"))?;
    let verb: Vec<u16> = OsStr::new("runas").encode_wide().chain(Some(0)).collect();
    let file: Vec<u16> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
    let args: Vec<u16> = OsStr::new("--auto-connect").encode_wide().chain(Some(0)).collect();
    let result = unsafe { ShellExecuteW(std::ptr::null_mut(), verb.as_ptr(), file.as_ptr(), args.as_ptr(), std::ptr::null(), 1) } as isize;
    if result > 32 { Ok(()) } else {
        Err("Windows elevation was cancelled or refused. Approve the UAC prompt to enable the device-wide IPv4 tunnel.".into())
    }
}

pub fn enable_proxy(http_address: &str, backup_path: &Path) -> Result<(), String> {
    if !is_loopback_socket(http_address) {
        return Err("Windows system proxy must point to a loopback address.".into());
    }
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let key = hkcu.open_subkey_with_flags(INTERNET_SETTINGS, winreg::enums::KEY_READ | winreg::enums::KEY_WRITE)
        .map_err(|e| format!("Cannot open Windows Internet Settings: {e}"))?;

    if backup_path.exists() {
        return Err("A previous Windows proxy recovery is still pending. Restart WARP-Tunnel as the same Windows user and restore the saved proxy settings before reconnecting.".into());
    }
    let snapshot = ProxySnapshot {
        proxy_enable: key.get_value("ProxyEnable").ok(),
        proxy_server: key.get_value("ProxyServer").ok(),
        proxy_override: key.get_value("ProxyOverride").ok(),
        auto_config_url: key.get_value("AutoConfigURL").ok(),
        managed_proxy_server: format!("http={http_address};https={http_address}"),
        managed_proxy_override: "localhost;127.*;192.168.*;<local>".into(),
    };
    let json = serde_json::to_vec_pretty(&snapshot).map_err(|e| e.to_string())?;
    fs::write(backup_path, json).map_err(|e| format!("Could not save proxy backup: {e}"))?;

    let apply_result = (|| {
        key.set_value("ProxyServer", &snapshot_managed_value(http_address)).map_err(|e| e.to_string())?;
        key.set_value("ProxyOverride", &"localhost;127.*;192.168.*;<local>".to_string()).map_err(|e| e.to_string())?;
        key.set_value("ProxyEnable", &1u32).map_err(|e| e.to_string())?;
        Ok::<(), String>(())
    })();

    if let Err(error) = apply_result {
        let _ = restore_u32(&key, "ProxyEnable", snapshot.proxy_enable);
        let _ = restore_string(&key, "ProxyServer", snapshot.proxy_server);
        let _ = restore_string(&key, "ProxyOverride", snapshot.proxy_override);
        let _ = restore_string(&key, "AutoConfigURL", snapshot.auto_config_url);
        refresh_dns();
        let _ = fs::remove_file(backup_path);
        return Err(format!("Could not apply Windows proxy settings; rollback was attempted: {error}"));
    }

    refresh_dns();
    Ok(())
}
pub fn restore_proxy(backup_path: &Path) -> Result<(), String> {
    if !backup_path.exists() { return Ok(()); }
    let bytes = fs::read(backup_path).map_err(|e| format!("Cannot read proxy backup: {e}"))?;
    let snapshot: ProxySnapshot = serde_json::from_slice(&bytes)
        .map_err(|e| format!("Proxy backup is invalid: {e}"))?;
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let key = hkcu.open_subkey_with_flags(INTERNET_SETTINGS, winreg::enums::KEY_READ | winreg::enums::KEY_WRITE)
        .map_err(|e| format!("Cannot open Windows Internet Settings for restore: {e}"))?;
    let current_server: Option<String> = key.get_value("ProxyServer").ok();
    let current_override: Option<String> = key.get_value("ProxyOverride").ok();
    let current_auto_config: Option<String> = key.get_value("AutoConfigURL").ok();
    let current_enabled: Option<u32> = key.get_value("ProxyEnable").ok();
    let server_is_ours_or_original =
        current_server == Some(snapshot.managed_proxy_server.clone()) ||
        current_server == snapshot.proxy_server;
    let override_is_ours_or_original =
        current_override == Some(snapshot.managed_proxy_override.clone()) ||
        current_override == snapshot.proxy_override;
    let enable_is_ours_or_original = current_enabled == Some(1) || current_enabled == snapshot.proxy_enable;
    if !server_is_ours_or_original || !override_is_ours_or_original ||
       current_auto_config != snapshot.auto_config_url || !enable_is_ours_or_original {
        fs::remove_file(backup_path).map_err(|e| format!("Proxy settings were changed outside WARP-Tunnel; backup cleanup failed: {e}"))?;
        return Err("Windows proxy settings changed outside WARP-Tunnel. They were left untouched rather than overwritten.".into());
    }

    restore_u32(&key, "ProxyEnable", snapshot.proxy_enable)?;
    restore_string(&key, "ProxyServer", snapshot.proxy_server)?;
    restore_string(&key, "ProxyOverride", snapshot.proxy_override)?;
    restore_string(&key, "AutoConfigURL", snapshot.auto_config_url)?;
    refresh_dns();
    fs::remove_file(backup_path).map_err(|e| format!("Settings restored, but backup could not be removed: {e}"))?;
    Ok(())
}

fn restore_u32(key: &RegKey, name: &str, value: Option<u32>) -> Result<(), String> {
    match value {
        Some(value) => key.set_value(name, &value).map_err(|e| e.to_string()),
        None => match key.delete_value(name) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.to_string()),
        },
    }
}

fn restore_string(key: &RegKey, name: &str, value: Option<String>) -> Result<(), String> {
    match value {
        Some(value) => key.set_value(name, &value).map_err(|e| e.to_string()),
        None => match key.delete_value(name) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.to_string()),
        },
    }
}

#[link(name = "wininet")]
extern "system" {
    fn InternetSetOptionW(h_internet: *mut std::ffi::c_void, option: u32, buffer: *mut std::ffi::c_void, length: u32) -> i32;
}

fn refresh_wininet() {
    unsafe {
        let _ = InternetSetOptionW(std::ptr::null_mut(), 39, std::ptr::null_mut(), 0);
        let _ = InternetSetOptionW(std::ptr::null_mut(), 37, std::ptr::null_mut(), 0);
    }
}

fn snapshot_managed_value(http_address: &str) -> String {
    format!("http={http_address};https={http_address}")
}

fn refresh_dns() {
    refresh_wininet();
    let _ = hidden_command("ipconfig").arg("/flushdns")
        .stdout(Stdio::null()).stderr(Stdio::null()).status();
}

pub fn start_tun(executable: &Path, socks_address: &str, marker: &Path, peer_ip: Option<&str>) -> Result<Child, String> {
    if !is_admin() { return Err("Administrator privileges are required for True TUN.".into()); }
    if !executable.is_file() {
        return Err(format!("tun2socks.exe was not found: {}", executable.display()));
    }
    if !socks_address.starts_with("127.0.0.1:") {
        return Err("The Aether SOCKS5 listener must remain bound to 127.0.0.1.".into());
    }

    let physical = default_physical_route()?;
    let proxy_uri = format!("socks5://{socks_address}");
    let mut child = hidden_command(executable)
        .args([
            "--device", "wintun",
            "--proxy", proxy_uri.as_str(),
            "--interface", physical.interface_name.as_str(),
            "--loglevel", "warn",
        ])
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped())
        .spawn().map_err(|e| format!("Could not launch tun2socks: {e}"))?;

    let clean_peer = peer_ip.and_then(|raw| raw.parse::<Ipv4Addr>().ok()).map(|ip| ip.to_string());
    let mut journal = TunMarker {
        routes: Vec::new(),
        tun_pid: child.id(),
        tun_executable: executable.canonicalize().unwrap_or_else(|_| executable.to_path_buf()).to_string_lossy().to_string(),
    };
    let journal_bytes = serde_json::to_vec(&journal).map_err(|e| e.to_string())?;
    if let Err(e) = fs::write(marker, journal_bytes) {
        kill_process_tree(&mut child);
        return Err(format!("Could not write initial TUN recovery journal: {e}"));
    }

    let result: Result<(), String> = (|| {
        let tun_index = wait_for_tun_adapter()?;
        let tun_name_arg = format!("name={TUN_NAME}");
        let tun_addr_arg = format!("addr={TUN_ADDRESS}");
        let tun_mask_arg = format!("mask={TUN_MASK}");
        run_checked("netsh", &[
            "interface", "ipv4", "set", "address",
            tun_name_arg.as_str(), "source=static",
            tun_addr_arg.as_str(), tun_mask_arg.as_str(), "gateway=none",
        ])?;
        run_checked("netsh", &[
            "interface", "ipv4", "set", "interface", TUN_NAME, "metric=1", "mtu=1360",
        ])?;

        // Keep Cloudflare's known Anycast ranges on the physical interface so
        // the outer MASQUE connection cannot be routed back into its own tunnel.
        add_managed_route(&mut journal, marker, "162.159.192.0", "255.255.192.0", &physical.gateway.to_string(), physical.if_index)?;
        add_managed_route(&mut journal, marker, "188.114.96.0", "255.255.240.0", &physical.gateway.to_string(), physical.if_index)?;
        if let Some(peer) = clean_peer.as_deref() {
            add_managed_route(&mut journal, marker, peer, "255.255.255.255", &physical.gateway.to_string(), physical.if_index)?;
        }

        // The official Windows tun2socks setup uses the Wintun address as the
        // next hop for the default IPv4 route. Specific LAN and Cloudflare
        // peer routes above remain on the physical interface.
        add_managed_route(&mut journal, marker, "0.0.0.0", "0.0.0.0", TUN_GATEWAY, tun_index)?;

        run_checked("netsh", &[
            "interface", "ipv4", "set", "dnsservers",
            &format!("name={TUN_NAME}"), "static", "1.1.1.1", "primary", "validate=no",
        ])?;
        refresh_dns();
        Ok(())
    })();

    if let Err(error) = result {
        if cleanup_routes(marker).is_ok() { let _ = fs::remove_file(marker); }
        kill_process_tree(&mut child);
        return Err(format!("True TUN setup failed and rollback was attempted: {error}"));
    }
    Ok(child)
}

pub fn stop_tun(child: &mut Option<Child>, marker: &Path) -> Result<(), String> {
    let cleanup = cleanup_routes(marker);
    if let Some(mut process) = child.take() { kill_process_tree(&mut process); }
    if cleanup.is_ok() { let _ = fs::remove_file(marker); }
    refresh_dns();
    cleanup
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RouteEntry {
    network: String,
    mask: String,
    gateway: String,
    if_index: u32,
}

#[derive(Debug, Serialize, Deserialize)]
struct TunMarker {
    routes: Vec<RouteEntry>,
    tun_pid: u32,
    tun_executable: String,
}

pub fn recover_tun_routes(marker: &Path) -> Result<(), String> {
    if !marker.exists() { return Ok(()); }
    if !is_admin() {
        return Err("A previous TUN session left a recovery marker. Run once as Administrator to restore routes.".into());
    }
    let bytes = fs::read(marker).map_err(|e| format!("Cannot read TUN recovery journal: {e}"))?;
    let journal: TunMarker = serde_json::from_slice(&bytes)
        .map_err(|e| format!("TUN recovery journal is invalid: {e}"))?;
    let cleanup_result = cleanup_routes(marker);
    let stop_result = stop_orphan_tun(&journal);
    cleanup_result?;
    stop_result?;
    let _ = fs::remove_file(marker);
    Ok(())
}

fn cleanup_routes(marker: &Path) -> Result<(), String> {
    if !marker.exists() { return Ok(()); }
    let data = fs::read(marker).map_err(|e| format!("Cannot read TUN recovery journal: {e}"))?;
    let journal: TunMarker = serde_json::from_slice(&data)
        .map_err(|e| format!("TUN recovery journal is invalid: {e}"))?;
    let mut errors = Vec::new();

    for route in &journal.routes {
        let if_index = route.if_index.to_string();
        match hidden_command("route")
            .args(["delete", route.network.as_str(), "mask", route.mask.as_str(), route.gateway.as_str(), "if", if_index.as_str()])
            .stdout(Stdio::null()).stderr(Stdio::null()).status() {
            Ok(status) if status.success() => {},
            Ok(_) if route_still_exists(route) => {
                errors.push(format!("Could not remove managed route {} mask {} via {}", route.network, route.mask, route.gateway));
            }
            Ok(_) => {},
            Err(e) => errors.push(e.to_string()),
        }
    }

    let tun_name_arg = format!("name={TUN_NAME}");
    let _ = hidden_command("netsh").args([
        "interface", "ipv4", "set", "dnsservers",
        tun_name_arg.as_str(), "dhcp",
    ]).stdout(Stdio::null()).stderr(Stdio::null()).status();
    let _ = hidden_command("netsh").args([
        "interface", "ipv4", "set", "address",
        tun_name_arg.as_str(), "source=dhcp",
    ]).stdout(Stdio::null()).stderr(Stdio::null()).status();
    if errors.is_empty() { Ok(()) } else { Err(errors.join("; ")) }
}

fn route_still_exists(route: &RouteEntry) -> bool {
    let prefix = route.mask.parse::<Ipv4Addr>()
        .map(|mask| mask.octets().iter().map(|octet| octet.count_ones()).sum::<u32>())
        .unwrap_or(0);
    let script = format!(
        "$r = Get-NetRoute -DestinationPrefix '{}/{}' -InterfaceIndex {} -NextHop '{}' -ErrorAction SilentlyContinue; if ($r) {{ exit 1 }}",
        route.network, prefix, route.if_index, route.gateway
    );
    powershell(&script).is_err()
}

fn stop_orphan_tun(journal: &TunMarker) -> Result<(), String> {
    let escaped = journal.tun_executable.replace("'", "''");
    let script = format!(
        "$p = Get-CimInstance Win32_Process -Filter 'ProcessId = {}' -ErrorAction SilentlyContinue; if ($p -and $p.ExecutablePath -eq '{}') {{ Stop-Process -Id {} -Force -ErrorAction SilentlyContinue }}",
        journal.tun_pid, escaped, journal.tun_pid
    );
    powershell(&script).map(|_| ())
}

fn add_managed_route(
    journal: &mut TunMarker,
    marker: &Path,
    network: &str,
    mask: &str,
    gateway: &str,
    if_index: u32,
) -> Result<(), String> {
    let entry = RouteEntry {
        network: network.to_string(),
        mask: mask.to_string(),
        gateway: gateway.to_string(),
        if_index,
    };
    let if_index_text = if_index.to_string();
    run_checked("route", &[
        "add", network, "mask", mask, gateway, "metric", "1", "if", if_index_text.as_str(),
    ])?;
    journal.routes.push(entry.clone());
    let bytes = serde_json::to_vec(journal).map_err(|e| e.to_string())?;
    if let Err(error) = fs::write(marker, bytes) {
        let _ = hidden_command("route")
            .args(["delete", network, "mask", mask, gateway, "if", if_index_text.as_str()])
            .stdout(Stdio::null()).stderr(Stdio::null()).status();
        journal.routes.pop();
        return Err(format!("Could not update route recovery journal: {error}"));
    }
    Ok(())
}

fn run_checked(program: &str, args: &[&str]) -> Result<(), String> {
    let output = hidden_command(program).args(args).output()
        .map_err(|e| format!("Could not execute {program}: {e}"))?;
    if output.status.success() { return Ok(()); }
    Err(format!(
        "{program} failed ({}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    ))
}

fn powershell(script: &str) -> Result<String, String> {
    let output = hidden_command("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script])
        .output().map_err(|e| format!("PowerShell could not run: {e}"))?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_string());
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

fn default_physical_route() -> Result<PhysicalRoute, String> {
    let script = r"$r = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' | Where-Object {$_.NextHop -ne '0.0.0.0'} | Sort-Object RouteMetric | Select-Object -First 1; if ($null -eq $r) { throw 'No IPv4 default route found' }; $a = Get-NetAdapter -InterfaceIndex $r.InterfaceIndex; Write-Output ($r.NextHop + '|' + $r.InterfaceIndex + '|' + $a.Name)";
    let output = powershell(script)?;
    let parts: Vec<&str> = output.split('|').collect();
    if parts.len() != 3 { return Err(format!("Unexpected default route response: {output}")); }
    let gateway: Ipv4Addr = parts[0].parse().map_err(|_| "Invalid physical gateway address".to_string())?;
    let if_index = parts[1].parse().map_err(|_| "Invalid physical interface index".to_string())?;
    Ok(PhysicalRoute { gateway, if_index, interface_name: parts[2].to_string() })
}

fn wait_for_tun_adapter() -> Result<u32, String> {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(20) {
        let result = powershell("$a = Get-NetAdapter -Name 'wintun' -ErrorAction SilentlyContinue; if ($a) { Write-Output $a.ifIndex }");
        if let Ok(value) = result {
            if let Ok(index) = value.trim().parse::<u32>() { return Ok(index); }
        }
        thread::sleep(Duration::from_millis(250));
    }
    Err("Timed out waiting for the Wintun adapter. Check that wintun.dll is beside tun2socks.exe.".into())
}

pub fn kill_process_tree(child: &mut Child) {
    let pid = child.id().to_string();
    let _ = hidden_command("taskkill").args(["/PID", pid.as_str(), "/T", "/F"])
        .stdout(Stdio::null()).stderr(Stdio::null()).status();
    let _ = child.kill();
    let _ = child.wait();
}
