use colored::Colorize;
use crate::parsers::os::{DeepServiceInfo, OsInfo};
use crate::parsers::ports::PortInfo;
use crate::parsers::services::ServiceInfo;
use crate::parsers::vulns::VulnFinding;
use crate::parsers::web::WebInfo;
use crate::rules::risks::{
    AttackSurface, FlowStep, RiskFinding, RiskLevel, RiskSeverity, Suggestion,
};
use crate::utils::progress::ScanTimer;

fn heading(text: &str) -> String {
    format!("{}", text.bright_cyan().bold())
}

pub fn print_quick_report(target: &str, ports: &[PortInfo], timer: &ScanTimer) {
    println!("{}", heading("QUICK SCAN"));
    println!("  Target: {}", target.bright_cyan());
    println!();
    println!("  Host is UP");
    println!();

    if ports.is_empty() {
        println!("  No open ports found.");
    } else {
        println!("{}", heading("Open Ports:"));
        for p in ports {
            println!(
                "    {}/{}  →  {}",
                p.number.to_string().yellow(),
                p.protocol,
                p.service.to_uppercase().bright_cyan(),
            );
        }
    }

    println!();
    println!("{} {} open port(s) detected", heading("Summary:"), ports.len().to_string().yellow());
    println!();
    println!("{}", format!("Scan completed in {}", timer.display_elapsed()).green());
    println!();
}

pub fn print_web_deep_report(
    target: &str,
    url: &str,
    info: &WebInfo,
    services: &[DeepServiceInfo],
    nikto_findings: &[VulnFinding],
    nuclei_findings: &[VulnFinding],
    gobuster_paths: &[String],
    timer: &ScanTimer,
) {
    println!("{}", heading("WEB DEEP RECON"));
    println!("  Target: {} (via {})", target.bright_cyan(), url.cyan());
    println!();
    println!("  Host is UP");
    println!();

    if let Some(ref title) = info.title {
        println!("  Title: {}", title.bright_cyan());
        println!();
    }

    if let Some(ref cloud) = info.cloud_provider {
        println!("{}", heading("Hosting / CDN:"));
        println!("  - {}", cloud.bright_cyan());
        println!();
    }

    if !services.is_empty() {
        println!("{}", heading("Open Ports:"));
        for s in services {
            println!(
                "    {}/{}  →  {}",
                s.port.to_string().yellow(),
                s.protocol,
                s.label().bright_cyan(),
            );
        }
        println!();
    }

    if !info.technologies.is_empty() {
        println!("{}", heading("Technologies:"));
        for t in &info.technologies {
            println!("  - {}", t);
        }
        println!();
    }

    if !info.ssl_tls_versions.is_empty() || info.ssl_cert_valid.is_some() {
        println!("{}", heading("SSL/TLS:"));
        if let Some(ref cert) = info.ssl_cert_valid {
            let cert_clean = cert.split('\n').next().unwrap_or(cert);
            println!("  - {}", cert_clean);
        }
        if !info.ssl_tls_versions.is_empty() {
            println!("  - Protocols: {}", info.ssl_tls_versions.join(", ").bright_cyan());
        }
        if info.ssl_weak_ciphers {
            println!("  {} Weak ciphers detected", "[WARNING]".yellow());
        }
        println!();
    }

    if !info.security_headers.is_empty() {
        println!("{}", heading("Security Headers:"));
        for h in &info.security_headers {
            if h.present {
                println!("  - {}  [OK]", h.name.green());
            } else {
                println!("  - {}  [MISSING]", h.name.red());
            }
        }
        println!();
    }

    if !info.interesting_paths.is_empty() {
        println!("{}", heading("Interesting Paths:"));
        for p in info.interesting_paths.iter().take(10) {
            println!("  - {}", p.bright_cyan());
        }
        println!();
    }

    if !gobuster_paths.is_empty() {
        println!("{}", heading("Gobuster Discoveries:"));
        for p in gobuster_paths.iter().take(10) {
            println!("  - {}", p.green());
        }
        println!();
    }

    if !nikto_findings.is_empty() {
        println!("{}", heading("Nikto Findings:"));
        for f in nikto_findings.iter().take(15) {
            let tag = match f.severity {
                RiskSeverity::High => "[HIGH]".red().bold(),
                RiskSeverity::Medium => "[MEDIUM]".yellow(),
                RiskSeverity::Low => "[LOW]".blue(),
            };
            let id_str = if !f.id.is_empty() {
                format!(" ({})", f.id.yellow())
            } else {
                String::new()
            };
            println!("  {} {}{}", tag, f.title, id_str);
        }
        println!();
    }

    if !nuclei_findings.is_empty() {
        println!("{}", heading("Nuclei Findings:"));
        for f in nuclei_findings.iter().take(15) {
            let tag = match f.severity {
                RiskSeverity::High => "[HIGH]".red().bold(),
                RiskSeverity::Medium => "[MEDIUM]".yellow(),
                RiskSeverity::Low => "[LOW]".blue(),
            };
            let id_str = if !f.id.is_empty() {
                format!(" ({})", f.id.yellow())
            } else {
                String::new()
            };
            println!("  {} {}{}", tag, f.title, id_str);
        }
        println!();
    }

    println!("{}", format!("Scan completed in {}", timer.display_elapsed()).green());
    println!();
}

pub fn print_deep_report(
    target: &str,
    services: &[DeepServiceInfo],
    os_info: &OsInfo,
    vuln_findings: &[VulnFinding],
    traceroute: &[String],
    timer: &ScanTimer,
) {
    println!("{}", heading("DEEP RECON"));
    println!("  Target: {}", target.bright_cyan());
    println!();
    println!("  Host is UP");
    println!();

    if services.is_empty() {
        println!("  No open ports found.");
        println!();
        println!("{}", format!("Scan completed in {}", timer.display_elapsed()).green());
        println!();
        return;
    }

    println!("{}", heading("Open Ports:"));
    for s in services {
        println!(
            "    {}/{}  →  {}",
            s.port.to_string().yellow(),
            s.protocol,
            s.label().bright_cyan(),
        );
    }
    println!();

    if let Some(ref os) = os_info.os_name {
        println!("{}", heading("OS Detection:"));
        println!("  - {}", os);
        if let Some(ref dev) = os_info.device_type {
            println!("  - Device type: {}", dev);
        }
        if let Some(ref uptime) = os_info.uptime {
            println!("  - {}", uptime);
        }
        if let Some(ref acc) = os_info.accuracy {
            println!("  - Accuracy: {}%", acc.to_string().yellow());
        }
        println!();
    }

    if !vuln_findings.is_empty() {
        println!("{}", heading("Vulnerabilities:"));
        for f in vuln_findings.iter().take(20) {
            let tag = match f.severity {
                RiskSeverity::High => "[HIGH]".red().bold(),
                RiskSeverity::Medium => "[MEDIUM]".yellow(),
                RiskSeverity::Low => "[LOW]".blue(),
            };
            let port_str = if f.port > 0 {
                format!(":{}", f.port.to_string().yellow())
            } else {
                String::new()
            };
            let _id_str = if !f.id.is_empty() {
                format!(" ({})", f.id.yellow())
            } else {
                String::new()
            };
            println!("  {} Port{}{}{}", tag, port_str, if f.port > 0 { " — " } else { " " }, f.title);
        }
        println!();
    }

    if !traceroute.is_empty() {
        println!("{}", heading("Traceroute:"));
        for hop in traceroute.iter().take(10) {
            println!("  {}", hop);
        }
        println!();
    }

    let risk_level = compute_deep_risk_level(vuln_findings);
    let risk_str = match risk_level {
        RiskLevel::High => "[HIGH]".red().bold(),
        RiskLevel::Medium => "[MEDIUM]".yellow().bold(),
        RiskLevel::Low => "[LOW]".green().bold(),
    };
    println!("{} {}", heading("Risk Level:"), risk_str);
    println!();

    let vuln_high = vuln_findings.iter().filter(|f| matches!(f.severity, RiskSeverity::High)).count();
    let vuln_medium = vuln_findings.iter().filter(|f| matches!(f.severity, RiskSeverity::Medium)).count();
    let vuln_low = vuln_findings.iter().filter(|f| matches!(f.severity, RiskSeverity::Low)).count();
    let port_count = services.len();

    println!("{}", heading("Summary:"));
    println!("  {} open ports, {} findings ({} high, {} medium, {} low)",
        port_count.to_string().yellow(),
        vuln_findings.len().to_string().yellow(),
        vuln_high.to_string().red(),
        vuln_medium.to_string().yellow(),
        vuln_low.to_string().blue(),
    );
    println!();
    println!("{}", format!("Scan completed in {}", timer.display_elapsed()).green());
    println!();
}

fn compute_deep_risk_level(findings: &[VulnFinding]) -> RiskLevel {
    let highs = findings.iter().filter(|f| matches!(f.severity, RiskSeverity::High)).count();
    let mediums = findings.iter().filter(|f| matches!(f.severity, RiskSeverity::Medium)).count();

    if highs > 0 {
        RiskLevel::High
    } else if mediums > 2 {
        RiskLevel::Medium
    } else if !findings.is_empty() {
        RiskLevel::Medium
    } else {
        RiskLevel::Low
    }
}

pub fn print_fetch_report(
    target: &str,
    services: &[ServiceInfo],
    findings: &[RiskFinding],
    suggestions: &[Suggestion],
    attack_surface: &AttackSurface,
    flow: &[FlowStep],
    risk_level: &RiskLevel,
    summary: &str,
    timer: &ScanTimer,
) {
    println!("{}", heading("FETCH MODE"));
    println!("  Target: {}", target.bright_cyan());
    println!();
    println!("  Host is UP");
    println!();

    if services.is_empty() {
        println!("  No open ports found.");
        return;
    }

    println!("{}", heading("Open Ports:"));
    for s in services {
        let version_info = if !s.product.is_empty() {
            format!("{} {}", s.product.bright_cyan(), s.version.yellow())
        } else {
            s.service.to_uppercase().bright_cyan().to_string()
        };
        println!(
            "    {}/{}  →  {}",
            s.port.to_string().yellow(),
            s.protocol,
            version_info,
        );
    }
    println!();

    if !findings.is_empty() {
        println!("{}", heading("Findings:"));
        for f in findings {
            let severity_tag = match f.severity {
                RiskSeverity::High => "[HIGH]".red().bold(),
                RiskSeverity::Medium => "[MEDIUM]".yellow(),
                RiskSeverity::Low => "[LOW]".blue(),
            };
            println!("  {} Port {}: {}", severity_tag, f.port, f.message);
        }
        println!();
    }

    println!("{}", heading("Attack Surface:"));
    for cat in &attack_surface.categories {
        println!("  - {}", cat);
    }
    println!();

    if !flow.is_empty() {
        println!("{}", heading("Recommended Flow:"));
        for step in flow {
            println!("  {}. {}", step.step, step.description.bright_cyan());
        }
        println!();
    }

    if !suggestions.is_empty() {
        println!("{}", heading("Suggested Commands:"));
        for s in suggestions.iter().take(6) {
            let tag = match s.confidence.to_lowercase().as_str() {
                "high" => "[HIGH]".red().bold(),
                "medium" => "[MED]".yellow(),
                _ => "[LOW]".blue(),
            };
            println!("  {} > {}", tag, s.command.cyan());
        }
        println!();
    }

    let risk_str = match risk_level {
        RiskLevel::High => "[HIGH]".red().bold(),
        RiskLevel::Medium => "[MEDIUM]".yellow().bold(),
        RiskLevel::Low => "[LOW]".green().bold(),
    };
    println!("{} {}", heading("Risk Level:"), risk_str);
    println!();

    println!("{}", heading("Summary:"));
    println!("  {}", summary);
    println!();
    println!("{}", format!("Scan completed in {}", timer.display_elapsed()).green());
    println!();
}

pub fn print_web_report(
    target: &str,
    url: &str,
    info: &WebInfo,
    findings: &[(String, RiskSeverity)],
    suggestions: &[Suggestion],
    risk_level: &RiskLevel,
    summary: &str,
    timer: &ScanTimer,
) {
    println!("{}", heading("WEB RECON"));
    println!("  Target: {} (via {})", target.bright_cyan(), url.cyan());
    println!();
    println!("  Host is UP");
    println!();

    if let Some(ref title) = info.title {
        println!("  Title: {}", title.bright_cyan());
        println!();
    }

    if let Some(ref cloud) = info.cloud_provider {
        println!("{}", heading("Hosting / CDN:"));
        println!("  - {}", cloud.bright_cyan());
        println!();
    }

    if !info.technologies.is_empty() {
        println!("{}", heading("Technologies:"));
        for t in &info.technologies {
            println!("  - {}", t);
        }
        println!();
    }

    if !info.http_methods.is_empty() {
        println!("{}", heading("HTTP Methods:"));
        for m in &info.http_methods {
            let display = if info.dangerous_methods.contains(m) {
                format!("{} {}", m.red().bold(), "[DANGEROUS]".yellow())
            } else {
                m.green().to_string()
            };
            println!("  - {}", display);
        }
        println!();
    }

    if let Some(ref fw) = info.framework {
        println!("{}: {}", heading("Framework"), fw.bright_cyan());
        println!();
    }

    if let Some(ref cms) = info.cms {
        println!("{}: {}", heading("CMS"), cms.bright_cyan());
        println!();
    }

    if !info.ssl_tls_versions.is_empty() || info.ssl_cert_valid.is_some() {
        println!("{}", heading("SSL/TLS:"));
        if let Some(ref cert) = info.ssl_cert_valid {
            let cert_clean = cert.split('\n').next().unwrap_or(cert);
            println!("  - {}", cert_clean);
        }
        if !info.ssl_tls_versions.is_empty() {
            println!("  - Protocols: {}", info.ssl_tls_versions.join(", ").bright_cyan());
        }
        if info.ssl_weak_ciphers {
            println!("  {} Weak ciphers detected", "[WARNING]".yellow());
        }
        println!();
    }

    if !info.security_headers.is_empty() {
        println!("{}", heading("Security Headers:"));
        for h in &info.security_headers {
            if h.present {
                println!("  - {}  [OK]", h.name.green());
            } else {
                println!("  - {}  [MISSING]", h.name.red());
            }
        }
        println!();
    }

    if !info.backup_files.is_empty() {
        println!("{}", heading("Backup / Config Files:"));
        for f in &info.backup_files {
            println!("  - {}", f.yellow());
        }
        println!();
    }

    if !info.interesting_paths.is_empty() {
        println!("{}", heading("Interesting Paths:"));
        for p in info.interesting_paths.iter().take(8) {
            println!("  - {}", p.bright_cyan());
        }
        println!();
    }

    if !findings.is_empty() {
        println!("{}", heading("Findings:"));
        for (msg, severity) in findings {
            let tag = match severity {
                RiskSeverity::High => "[HIGH]".red().bold(),
                RiskSeverity::Medium => "[MEDIUM]".yellow(),
                RiskSeverity::Low => "[LOW]".blue(),
            };
            let colored_msg = match severity {
                RiskSeverity::High => msg.red().to_string(),
                RiskSeverity::Medium => msg.yellow().to_string(),
                RiskSeverity::Low => msg.blue().to_string(),
            };
            println!("  {} {}", tag, colored_msg);
        }
        println!();
    }

    if !suggestions.is_empty() {
        println!("{}", heading("Suggested Commands:"));
        for s in suggestions.iter().take(6) {
            let tag = match s.confidence.to_lowercase().as_str() {
                "high" => "[HIGH]".red().bold(),
                "medium" => "[MED]".yellow(),
                _ => "[LOW]".blue(),
            };
            println!("  {} > {}", tag, s.command.cyan());
        }
        println!();
    }

    let risk_str = match risk_level {
        RiskLevel::High => "[HIGH]".red().bold(),
        RiskLevel::Medium => "[MEDIUM]".yellow().bold(),
        RiskLevel::Low => "[LOW]".green().bold(),
    };
    println!("{} {}", heading("Risk Level:"), risk_str);
    println!();

    println!("{}", heading("Summary:"));
    println!("  {}", summary);
    println!();
    println!("{}", format!("Scan completed in {}", timer.display_elapsed()).green());
    println!();
}
