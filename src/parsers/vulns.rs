use serde::Serialize;
use crate::rules::risks::RiskSeverity;

#[derive(Debug, Clone, Serialize)]
pub struct VulnFinding {
    pub port: u16,
    pub id: String,
    pub title: String,
    pub severity: RiskSeverity,
}

pub fn parse_vuln_scripts(output: &str) -> Vec<VulnFinding> {
    let mut findings = Vec::new();
    let mut current_port: u16 = 0;
    for line in output.lines() {
        let t = line.trim();

        if t.starts_with("Nmap scan report for") {
            continue;
        }

        if t.ends_with("/tcp") || t.ends_with("/udp") {
            let parts: Vec<&str> = t.split('/').collect();
            if let Ok(p) = parts[0].parse::<u16>() {
                current_port = p;
            }
            continue;
        }

        if t.starts_with("| ") || t.starts_with("|_") {
            let clean = t.trim_start_matches("| ").trim_start_matches("|_").trim();
            if clean.is_empty() {
                continue;
            }

            let severity = if clean.to_lowercase().contains("cve-")
                || clean.to_lowercase().contains("vulnerable")
                || clean.to_lowercase().contains("critical")
            {
                RiskSeverity::High
            } else if clean.to_lowercase().contains("medium")
                || clean.to_lowercase().contains("warning")
            {
                RiskSeverity::Medium
            } else {
                RiskSeverity::Low
            };

            let id = if let Some(cve_start) = clean.to_lowercase().find("cve-") {
                let rest = &clean[cve_start..];
                let end = rest.find(|c: char| !c.is_alphanumeric() && c != '-' && c != '_').unwrap_or(rest.len());
                rest[..end].to_uppercase()
            } else {
                String::new()
            };

            findings.push(VulnFinding {
                port: current_port,
                id,
                title: clean.to_string(),
                severity,
            });
        }
    }

    findings
}

pub fn parse_nikto_output(output: &str) -> Vec<VulnFinding> {
    let mut findings = Vec::new();

    for line in output.lines() {
        let t = line.trim();
        if t.starts_with("+") {
            let details = t.trim_start_matches('+').trim();

            let severity = if details.to_lowercase().contains("cve-")
                || details.to_lowercase().contains("vulnerable")
                || details.contains("XSS")
                || details.contains("SQL")
            {
                RiskSeverity::High
            } else if details.contains("Missing")
                || details.contains("info")
                || details.to_lowercase().contains("warning")
            {
                RiskSeverity::Medium
            } else {
                RiskSeverity::Low
            };

            let id = if let Some(cve_start) = details.to_lowercase().find("cve-") {
                let rest = &details[cve_start..];
                let end = rest.find(|c: char| !c.is_alphanumeric() && c != '-' && c != '_').unwrap_or(rest.len());
                rest[..end].to_uppercase()
            } else {
                String::new()
            };

            findings.push(VulnFinding {
                port: 0,
                id,
                title: details.to_string(),
                severity,
            });
        }
    }

    findings
}

pub fn parse_nuclei_output(output: &str) -> Vec<VulnFinding> {
    let mut findings = Vec::new();

    for line in output.lines() {
        let t = line.trim();
        if t.contains("[cve]") || t.contains("[http]") || t.contains("[ssl]") || t.contains("[dns]") {
            let re = regex::Regex::new(r"\[(\w+)\]\s+\[(\w+)\]\s+(.+?)\s+(\S+)$").unwrap();
            if let Some(caps) = re.captures(t) {
                let _template_type = caps[1].to_string();
                let severity_str = caps[2].to_string();
                let name = caps[3].to_string();

                let severity = match severity_str.to_lowercase().as_str() {
                    "critical" | "high" => RiskSeverity::High,
                    "medium" => RiskSeverity::Medium,
                    _ => RiskSeverity::Low,
                };

                let id = if let Some(cve_start) = name.to_lowercase().find("cve-") {
                    let rest = &name[cve_start..];
                    let end = rest.find(|c: char| !c.is_alphanumeric() && c != '-' && c != '_').unwrap_or(rest.len());
                    rest[..end].to_uppercase()
                } else {
                    String::new()
                };

                findings.push(VulnFinding {
                    port: 0,
                    id,
                    title: name,
                    severity,
                });
            }
        }
    }

    findings
}
