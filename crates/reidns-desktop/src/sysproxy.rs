use std::net::IpAddr;

/// Discovers the operating system's real upstream DNS servers (skipping loopback stubs),
/// mirroring Android's `ConnectivityManager` system DNS discovery.
pub fn discover_system_dns() -> Vec<String> {
    let mut out = Vec::new();
    #[cfg(unix)]
    {
        for path in ["/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"] {
            if let Ok(raw) = std::fs::read_to_string(path) {
                for line in raw.lines() {
                    let t = line.trim();
                    if let Some(rest) = t.strip_prefix("nameserver") {
                        let ip_str = rest.split_whitespace().next().unwrap_or("").trim();
                        if let Ok(ip) = ip_str.parse::<IpAddr>() {
                            if !ip.is_loopback() && !ip.is_unspecified() {
                                let s = ip.to_string();
                                if !out.contains(&s) {
                                    out.push(s);
                                }
                            }
                        }
                    }
                }
            }
            if !out.is_empty() {
                break;
            }
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        if let Ok(output) = std::process::Command::new("netsh")
            .args(["interface", "ip", "show", "dnsservers"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            let text = String::from_utf8_lossy(&output.stdout);
            for tok in text.split_whitespace() {
                if let Ok(ip) = tok.parse::<IpAddr>() {
                    if !ip.is_loopback() && !ip.is_unspecified() {
                        let s = ip.to_string();
                        if !out.contains(&s) {
                            out.push(s);
                        }
                    }
                }
            }
        }
    }
    out
}

/// Snapshot of previous OS proxy state so we restore cleanly on disconnect/exit.
#[derive(Debug, Clone, Default)]
pub struct SystemProxyGuard {
    active: bool,
    #[cfg(windows)]
    prev_enable: Option<String>,
    #[cfg(windows)]
    prev_server: Option<String>,
    #[cfg(target_os = "linux")]
    prev_gnome_mode: Option<String>,
}

impl SystemProxyGuard {
    pub fn enable(&mut self, socks_port: u16, http_port: u16) -> Result<(), String> {
        self.disable();
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            const KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";

            self.prev_enable = query_reg_value(KEY, "ProxyEnable");
            self.prev_server = query_reg_value(KEY, "ProxyServer");

            let server = if http_port > 0 {
                format!("127.0.0.1:{http_port}")
            } else if socks_port > 0 {
                format!("socks=127.0.0.1:{socks_port}")
            } else {
                return Err("No local proxy port enabled".into());
            };

            let status1 = std::process::Command::new("reg")
                .args(["add", KEY, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "1", "/f"])
                .creation_flags(CREATE_NO_WINDOW)
                .status()
                .map_err(|e| format!("reg ProxyEnable failed: {e}"))?;
            let status2 = std::process::Command::new("reg")
                .args(["add", KEY, "/v", "ProxyServer", "/t", "REG_SZ", "/d", &server, "/f"])
                .creation_flags(CREATE_NO_WINDOW)
                .status()
                .map_err(|e| format!("reg ProxyServer failed: {e}"))?;
            let _ = std::process::Command::new("reg")
                .args([
                    "add",
                    KEY,
                    "/v",
                    "ProxyOverride",
                    "/t",
                    "REG_SZ",
                    "/d",
                    "localhost;127.*;10.*;172.16.*;192.168.*;<local>",
                    "/f",
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .status();

            if !status1.success() || !status2.success() {
                return Err("Failed to configure Windows System Proxy".into());
            }
            self.active = true;
            return Ok(());
        }

        #[cfg(target_os = "linux")]
        {
            if let Ok(out) = std::process::Command::new("gsettings")
                .args(["get", "org.gnome.system.proxy", "mode"])
                .output()
            {
                if out.status.success() {
                    self.prev_gnome_mode =
                        Some(String::from_utf8_lossy(&out.stdout).trim().to_string());
                    let _ = std::process::Command::new("gsettings")
                        .args(["set", "org.gnome.system.proxy", "mode", "'manual'"])
                        .status();
                    if http_port > 0 {
                        let p = http_port.to_string();
                        let _ = std::process::Command::new("gsettings")
                            .args(["set", "org.gnome.system.proxy.http", "host", "'127.0.0.1'"])
                            .status();
                        let _ = std::process::Command::new("gsettings")
                            .args(["set", "org.gnome.system.proxy.http", "port", &p])
                            .status();
                        let _ = std::process::Command::new("gsettings")
                            .args(["set", "org.gnome.system.proxy.https", "host", "'127.0.0.1'"])
                            .status();
                        let _ = std::process::Command::new("gsettings")
                            .args(["set", "org.gnome.system.proxy.https", "port", &p])
                            .status();
                    }
                    if socks_port > 0 {
                        let p = socks_port.to_string();
                        let _ = std::process::Command::new("gsettings")
                            .args(["set", "org.gnome.system.proxy.socks", "host", "'127.0.0.1'"])
                            .status();
                        let _ = std::process::Command::new("gsettings")
                            .args(["set", "org.gnome.system.proxy.socks", "port", &p])
                            .status();
                    }
                    self.active = true;
                    return Ok(());
                }
            }
            // KDE Plasma fallback (kwriteconfig6 / kwriteconfig5)
            for bin in ["kwriteconfig6", "kwriteconfig5"] {
                if std::process::Command::new(bin)
                    .args(["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType", "1"])
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false)
                {
                    if http_port > 0 {
                        let v = format!("http://127.0.0.1:{http_port}");
                        let _ = std::process::Command::new(bin)
                            .args(["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "httpProxy", &v])
                            .status();
                        let _ = std::process::Command::new(bin)
                            .args(["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "httpsProxy", &v])
                            .status();
                    }
                    if socks_port > 0 {
                        let v = format!("socks://127.0.0.1:{socks_port}");
                        let _ = std::process::Command::new(bin)
                            .args(["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "socksProxy", &v])
                            .status();
                    }
                    self.active = true;
                    return Ok(());
                }
            }
            // On tiling WMs (Hyprland/i3/Sway) without GNOME/KDE proxy daemon, local proxy still works cleanly!
            self.active = false;
            return Ok(());
        }

        #[cfg(not(any(windows, target_os = "linux")))]
        {
            let _ = (socks_port, http_port);
            Ok(())
        }
    }

    pub fn disable(&mut self) {
        if !self.active {
            return;
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            const KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
            let enable_val = self.prev_enable.as_deref().unwrap_or("0");
            let _ = std::process::Command::new("reg")
                .args(["add", KEY, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", enable_val, "/f"])
                .creation_flags(CREATE_NO_WINDOW)
                .status();
            if let Some(prev) = &self.prev_server {
                let _ = std::process::Command::new("reg")
                    .args(["add", KEY, "/v", "ProxyServer", "/t", "REG_SZ", "/d", prev, "/f"])
                    .creation_flags(CREATE_NO_WINDOW)
                    .status();
            }
        }
        #[cfg(target_os = "linux")]
        {
            if let Some(mode) = &self.prev_gnome_mode {
                let _ = std::process::Command::new("gsettings")
                    .args(["set", "org.gnome.system.proxy", "mode", mode])
                    .status();
            } else {
                for bin in ["kwriteconfig6", "kwriteconfig5"] {
                    if std::process::Command::new(bin)
                        .args(["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType", "0"])
                        .status()
                        .map(|s| s.success())
                        .unwrap_or(false)
                    {
                        break;
                    }
                }
            }
        }
        self.active = false;
    }

    pub fn is_active(&self) -> bool {
        self.active
    }
}

impl Drop for SystemProxyGuard {
    fn drop(&mut self) {
        self.disable();
    }
}

#[cfg(windows)]
fn query_reg_value(key: &str, name: &str) -> Option<String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let out = std::process::Command::new("reg")
        .args(["query", key, "/v", name])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        if line.contains(name) {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 3 {
                return Some(parts[2..].join(" "));
            }
        }
    }
    None
}
