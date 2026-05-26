use serde::Serialize;
use crate::parsers::services::ServiceInfo;

#[derive(Debug, Clone, Serialize)]
pub struct RiskFinding {
    pub port: u16,
    pub message: String,
    pub severity: RiskSeverity,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub enum RiskSeverity {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub enum RiskLevel {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Serialize)]
pub struct AttackSurface {
    pub categories: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FlowStep {
    pub step: usize,
    pub description: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Suggestion {
    pub command: String,
    pub confidence: String,
    pub rationale: String,
}

impl Suggestion {
    pub fn new(command: impl Into<String>, confidence: &str, rationale: impl Into<String>) -> Self {
        Self {
            command: command.into(),
            confidence: confidence.to_string(),
            rationale: rationale.into(),
        }
    }
}

pub fn evaluate_services(services: &[ServiceInfo]) -> Vec<RiskFinding> {
    let mut findings = Vec::new();

    for svc in services {
        let lower = format!("{} {}", svc.product, svc.version).to_lowercase();

        match svc.service.as_str() {
            "ssh" | "openssh" => {
                if lower.contains("openssh") {
                    let ver = extract_version(&lower, "openssh");
                    if let Some(v) = ver {
                        if is_version_less_than(&v, "8.0") {
                            findings.push(RiskFinding {
                                port: svc.port,
                                message: format!("OpenSSH {} — version appears outdated. Consider upgrading to 8.0+", v),
                                severity: RiskSeverity::Medium,
                            });
                        }
                        if v == "7.6" || v.starts_with("7.6") {
                            findings.push(RiskFinding {
                                port: svc.port,
                                message: format!("OpenSSH {} — known vulnerabilities in 7.x series. Audit recommended.", v),
                                severity: RiskSeverity::Medium,
                            });
                        }
                    }
                }
            }
            "http" | "https" => {
                if lower.contains("apache") {
                    let ver = extract_version(&lower, "apache");
                    if let Some(v) = ver {
                        if v == "2.4.49" {
                            findings.push(RiskFinding {
                                port: svc.port,
                                message: "Apache 2.4.49 — path traversal vulnerability (CVE-2021-41773).".into(),
                                severity: RiskSeverity::High,
                            });
                        }
                        if v == "2.4.50" {
                            findings.push(RiskFinding {
                                port: svc.port,
                                message: "Apache 2.4.50 — path traversal bypass (CVE-2021-42013).".into(),
                                severity: RiskSeverity::High,
                            });
                        }
                        if is_version_less_than(&v, "2.4.51") && v != "2.4.49" && v != "2.4.50" {
                            findings.push(RiskFinding {
                                port: svc.port,
                                message: format!("Apache {} — consider upgrading to 2.4.51+ for security patches.", v),
                                severity: RiskSeverity::Low,
                            });
                        }
                    }
                }
                if lower.contains("nginx") {
                    let ver = extract_version(&lower, "nginx");
                    if let Some(v) = ver {
                        if v == "1.20.0" {
                            findings.push(RiskFinding {
                                port: svc.port,
                                message: "nginx 1.20.0 — contains known buffer overflow (CVE-2021-23017).".into(),
                                severity: RiskSeverity::High,
                            });
                        }
                    }
                }
            }
            "ftp" => {
                if lower.contains("vsftpd") {
                    if lower.contains("2.3.4") {
                        findings.push(RiskFinding {
                            port: svc.port,
                            message: "vsftpd 2.3.4 — contains known backdoor. IMMEDIATE investigation required.".into(),
                            severity: RiskSeverity::High,
                        });
                    }
                }
            }
            "smb" | "microsoft-ds" | "netbios-ssn" => {
                findings.push(RiskFinding {
                    port: svc.port,
                    message: "SMB service exposed — potential for lateral movement if unpatched.".into(),
                    severity: RiskSeverity::Medium,
                });
            }
            _ => {}
        }
    }

    findings
}

pub fn compute_risk_level(findings: &[RiskFinding]) -> RiskLevel {
    let has_high = findings.iter().any(|f| f.severity == RiskSeverity::High);
    let has_medium = findings.iter().any(|f| f.severity == RiskSeverity::Medium);

    if has_high {
        RiskLevel::High
    } else if has_medium {
        RiskLevel::Medium
    } else {
        RiskLevel::Low
    }
}

pub fn summarize_attack_surface(services: &[ServiceInfo]) -> AttackSurface {
    let mut cats = Vec::new();
    let svc_names: Vec<&str> = services.iter().map(|s| s.service.as_str()).collect();

    if svc_names.iter().any(|s| *s == "http" || *s == "https") {
        cats.push("Web services detected".into());
    }
    if svc_names.iter().any(|s| *s == "ssh") {
        cats.push("SSH access exposed".into());
    }
    if svc_names.iter().any(|s| *s == "ftp") {
        cats.push("FTP service accessible".into());
    }
    if svc_names.iter().any(|s| *s == "smb" || *s == "microsoft-ds" || *s == "netbios-ssn") {
        cats.push("Windows file sharing exposed".into());
    }
    if svc_names.iter().any(|s| s.contains("mysql") || s.contains("postgresql") || s.contains("mongodb") || *s == "redis") {
        cats.push("Database service exposed".into());
    }
    if svc_names.iter().any(|s| *s == "smtp" || *s == "pop3" || *s == "imap") {
        cats.push("Mail services detected".into());
    }
    if svc_names.iter().any(|s| *s == "rdp" || *s == "ms-wbt-server") {
        cats.push("Remote desktop exposed".into());
    }
    if svc_names.iter().any(|s| *s == "telnet" || *s == "telnets") {
        cats.push("Insecure telnet service detected".into());
    }

    if cats.is_empty() {
        cats.push("Generic network services".into());
    }

    AttackSurface { categories: cats }
}

pub fn generate_recommended_flow(services: &[ServiceInfo], findings: &[RiskFinding]) -> Vec<FlowStep> {
    let mut steps = Vec::new();
    let mut step_num = 1;
    let svc_names: Vec<&str> = services.iter().map(|s| s.service.as_str()).collect();

    if svc_names.iter().any(|s| *s == "http" || *s == "https") {
        steps.push(FlowStep {
            step: step_num,
            description: "Enumerate web directories and technologies".into(),
        });
        step_num += 1;
    }
    if svc_names.iter().any(|s| *s == "smb" || *s == "microsoft-ds" || *s == "netbios-ssn") {
        steps.push(FlowStep {
            step: step_num,
            description: "Enumerate SMB shares and check for null sessions".into(),
        });
        step_num += 1;
    }
    if svc_names.iter().any(|s| *s == "ssh") {
        steps.push(FlowStep {
            step: step_num,
            description: "Audit SSH configuration and test credentials".into(),
        });
        step_num += 1;
    }
    if svc_names.iter().any(|s| *s == "ftp") {
        steps.push(FlowStep {
            step: step_num,
            description: "Test anonymous FTP access".into(),
        });
        step_num += 1;
    }
    if svc_names.iter().any(|s| s.contains("mysql") || s.contains("postgresql") || s.contains("mongodb")) {
        steps.push(FlowStep {
            step: step_num,
            description: "Check for default database credentials".into(),
        });
        step_num += 1;
    }

    let has_high_cve = findings.iter().any(|f| f.severity == RiskSeverity::High);
    if has_high_cve {
        steps.push(FlowStep {
            step: step_num,
            description: "Prioritize exploitation of high-severity vulnerabilities".into(),
        });
    }

    if steps.is_empty() {
        steps.push(FlowStep {
            step: 1,
            description: "Perform deeper service enumeration".into(),
        });
    }

    steps
}

pub fn generate_summary(_target: &str, services: &[ServiceInfo], _findings: &[RiskFinding], risk: &RiskLevel) -> String {
    let has_http = services.iter().any(|s| s.service == "http" || s.service == "https");
    let has_smb = services.iter().any(|s| s.service == "smb" || s.service == "microsoft-ds");

    let mut summary = String::new();

    match risk {
        RiskLevel::High => {
            if has_http {
                summary.push_str("Target exposes a high-risk web stack");
                if has_smb { summary.push_str(" with internal SMB access"); }
                summary.push_str(". Immediate investigation recommended.");
            } else {
                summary.push_str("Target exposes a high-risk service. Immediate investigation recommended.");
            }
        }
        RiskLevel::Medium => {
            if has_http && has_smb {
                summary.push_str(&format!(
                    "Target exposes {} services with an outdated web stack and SMB. Primary attack surface is HTTP.",
                    services.len(),
                ));
            } else if has_http {
                summary.push_str(&format!(
                    "Target exposes {} services with an outdated web stack. Primary attack surface is HTTP.",
                    services.len(),
                ));
            } else {
                summary.push_str(&format!(
                    "Target exposes {} services requiring review. Some outdated or misconfigured services detected.",
                    services.len(),
                ));
            }
        }
        RiskLevel::Low => {
            summary.push_str(&format!(
                "Target appears well-maintained. {} service(s) exposed with no critical findings.",
                services.len(),
            ));
        }
    }
    summary
}

pub fn suggest_next_steps(services: &[ServiceInfo], findings: &[RiskFinding], target: &str) -> Vec<Suggestion> {
    let mut suggestions = Vec::new();
    let svc_names: Vec<&str> = services.iter().map(|s| s.service.as_str()).collect();

    if svc_names.iter().any(|s| *s == "http" || *s == "https") {
        suggestions.push(Suggestion::new(
            format!("nikto -h http://{}/", target),
            "high",
            "Nikto is a standard web vulnerability scanner that checks for known issues",
        ));
        suggestions.push(Suggestion::new(
            format!("gobuster dir -u http://{}/ -w /usr/share/wordlists/dirb/common.txt", target),
            "medium",
            "Directory brute-force depends on wordlist quality; may miss custom paths",
        ));
        suggestions.push(Suggestion::new(
            format!("nuclei -u http://{}/", target),
            "high",
            "Nuclei uses community-maintained templates for broad CVE coverage",
        ));
    }

    if svc_names.iter().any(|s| *s == "smb" || *s == "microsoft-ds") {
        suggestions.push(Suggestion::new(
            format!("smbclient -L //{}", target),
            "medium",
            "SMB enumeration can reveal share names and null session access",
        ));
    }

    if svc_names.iter().any(|s| *s == "ssh") {
        suggestions.push(Suggestion::new(
            "searchsploit openssh".to_string(),
            "low",
            "Searchsploit results depend on exact version; may not match your target",
        ));
    }

    if svc_names.iter().any(|s| *s == "ftp") {
        suggestions.push(Suggestion::new(
            format!("ftp {}", target),
            "low",
            "Manual FTP inspection for anonymous access or misconfigurations",
        ));
    }

    if findings.iter().any(|f| f.severity == RiskSeverity::High) {
        suggestions.push(Suggestion::new(
            "⚠  High-risk findings detected — prioritize manual review.".to_string(),
            "high",
            "Critical vulnerabilities require immediate manual investigation",
        ));
    }

    suggestions
}

fn extract_version(input: &str, product: &str) -> Option<String> {
    let idx = input.find(product)?;
    let after = &input[idx + product.len()..];
    let after = after.trim();
    let version_chars: String = after.chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
    if version_chars.is_empty() { None } else { Some(version_chars) }
}

fn is_version_less_than(ver: &str, target: &str) -> bool {
    let v_parts: Vec<u32> = ver.split('.').filter_map(|p| p.parse().ok()).collect();
    let t_parts: Vec<u32> = target.split('.').filter_map(|p| p.parse().ok()).collect();

    for i in 0..v_parts.len().max(t_parts.len()) {
        let v = v_parts.get(i).copied().unwrap_or(0);
        let t = t_parts.get(i).copied().unwrap_or(0);
        if v < t { return true; }
        if v > t { return false; }
    }
    false
}
