use serde::Serialize;

#[derive(Debug, Clone, Default, Serialize)]
pub struct OsInfo {
    pub os_name: Option<String>,
    pub os_family: Option<String>,
    pub device_type: Option<String>,
    pub uptime: Option<String>,
    pub accuracy: Option<u8>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeepServiceInfo {
    pub port: u16,
    pub protocol: String,
    pub service: String,
    pub product: String,
    pub version: String,
    pub extra_info: String,
}

impl DeepServiceInfo {
    pub fn label(&self) -> String {
        if !self.product.is_empty() {
            let mut v = format!("{} {}", self.product, self.version);
            if !self.extra_info.is_empty() {
                v.push_str(&format!(" ({})", self.extra_info));
            }
            v
        } else {
            self.service.to_uppercase()
        }
    }
}

pub fn parse_os_detection(output: &str) -> OsInfo {
    let mut info = OsInfo::default();

    for line in output.lines() {
        let t = line.trim();
        if let Some(os) = t.strip_prefix("OS: ") {
            info.os_name = Some(os.to_string());
        }
        if let Some(fam) = t.strip_prefix("OS Family: ") {
            info.os_family = Some(fam.to_string());
        }
        if let Some(dev) = t.strip_prefix("Device type: ") {
            info.device_type = Some(dev.to_string());
        }
        if let Some(up) = t.strip_prefix("Uptime: ") {
            info.uptime = Some(up.to_string());
        }
        if let Some(_acc) = t.strip_prefix("OS CPE:") {
            continue;
        }
        if t.starts_with("Aggressive OS guesses:") || t.starts_with("OS details:") {
            if info.os_name.is_none() {
                let guess = t.split(':').nth(1).unwrap_or("").trim();
                if !guess.is_empty() {
                    info.os_name = Some(guess.to_string());
                }
            }
        }
    }

    for line in output.lines() {
        let t = line.trim();
        if t.starts_with("No exact OS matches") {
            continue;
        }
        if let Some(acc) = t.strip_prefix("OS guess accuracy: ") {
            let pct = acc.trim_end_matches('%').trim();
            info.accuracy = pct.parse::<u8>().ok();
        }
        if t.starts_with("Too many fingerprints") {
            info.os_name = Some("No exact match (too many fingerprints)".into());
        }
    }

    info
}

pub fn parse_deep_ports(output: &str) -> Vec<DeepServiceInfo> {
    let mut ports = Vec::new();
    let mut in_ports = false;

    for line in output.lines() {
        let t = line.trim();

        if t.starts_with("PORT") && t.contains("STATE") && t.contains("SERVICE") {
            in_ports = true;
            continue;
        }

        if in_ports && (t.is_empty() || t.starts_with("TRACEROUTE") || t.starts_with("OS:")) {
            in_ports = false;
            continue;
        }

        if in_ports {
            let re = regex::Regex::new(r"^(\d+)/(tcp|udp)\s+(open|filtered|closed)\s+(\S+)\s*(.*)$").ok();
            if let Some(caps) = re.and_then(|r| r.captures(t)) {
                let port: u16 = caps[1].parse().unwrap_or(0);
                let proto = caps[2].to_string();
                let svc = caps[4].to_string();
                let extra = caps.get(5).map(|m| m.as_str().trim()).unwrap_or("");

                if port == 0 {
                    continue;
                }

                let (product, version, extra_info) = if !extra.is_empty() {
                    let combined = extra.to_string();
                    let version_re = regex::Regex::new(r"\d+\.\d+[^\s]*").unwrap();
                    if let Some(ver_match) = version_re.find(&combined) {
                        let prod = combined[..ver_match.start()].trim().to_string();
                        let ver = ver_match.as_str().to_string();
                        let rest = combined[ver_match.end()..].trim().to_string();
                        (prod, ver, rest)
                    } else {
                        (combined, String::new(), String::new())
                    }
                } else {
                    (String::new(), String::new(), String::new())
                };

                ports.push(DeepServiceInfo {
                    port,
                    protocol: proto,
                    service: svc,
                    product,
                    version,
                    extra_info,
                });
            }
        }
    }

    ports
}

pub fn parse_traceroute(output: &str) -> Vec<String> {
    let mut hops = Vec::new();
    let mut in_trace = false;

    for line in output.lines() {
        let t = line.trim();
        if t.starts_with("TRACEROUTE") {
            in_trace = true;
            continue;
        }
        if in_trace {
            if t.is_empty() || t.starts_with("OS:") {
                break;
            }
            if !t.contains("hops") && !t.contains("HOP") {
                hops.push(t.to_string());
            }
        }
    }

    hops
}
