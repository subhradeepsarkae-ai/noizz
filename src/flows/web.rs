use crate::config::ScanConfig;
use crate::parsers::web::{
    detect_technologies_from_headers, generate_web_findings, parse_advanced_nse_output,
    parse_headers_output, parse_ssl_output, WebInfo,
};
use crate::reports::terminal::print_web_report;
use crate::reports::json;
use crate::rules::risks::{RiskLevel, RiskSeverity, Suggestion};
use crate::utils::detect;
use crate::utils::progress::{phase, ScanTimer};
use crate::utils::target::normalize;

const WEB_SCRIPTS: &str = concat!(
    "http-title,http-headers,http-server-header,",
    "http-methods,http-devframework,http-generator,",
    "http-security-headers,http-config-backup,",
    "http-errors,http-favicon,http-php-version",
);

pub fn run(raw_target: &str, config: &ScanConfig) -> anyhow::Result<String> {
    let timer = ScanTimer::start();
    let target = normalize(raw_target);
    let hostname = target.hostname.clone();

    if !detect::check_tool("nmap") {
        anyhow::bail!("nmap is required. Please install nmap.");
    }

    let mut port = target.port.unwrap_or(80);
    let mut port_str = port.to_string();
    let mut url = if port == 443 {
        format!("https://{}", hostname)
    } else {
        format!("http://{}:{}", hostname, port)
    };

    let mut info = WebInfo::default();

    // ── Phase 1: Web Discovery ──
    phase(1, 4, "Web Discovery");
    let web_args = vec![
        "-Pn", "-p", port_str.as_str(), config.nmap_timing(),
        "--script", WEB_SCRIPTS,
        hostname.as_str(),
    ];
    if let Ok(raw) = crate::utils::process::run_command("nmap", &web_args, 60) {
        info = parse_headers_output(&raw);
        parse_advanced_nse_output(&raw, &mut info);
        detect_technologies_from_headers(&mut info);
    }

    // Detect HTTPS redirect and re-run on port 443
    let redirect_to_https = info.title.as_deref().map(|t| t.to_lowercase().contains("redirect to https")).unwrap_or(false);
    if redirect_to_https && port != 443 {
        port = 443;
        port_str = port.to_string();
        url = format!("https://{}", hostname);
        info = WebInfo::default();

        let https_args = vec![
            "-Pn", "-p", port_str.as_str(), config.nmap_timing(),
            "--script", WEB_SCRIPTS,
            hostname.as_str(),
        ];
        if let Ok(raw) = crate::utils::process::run_command("nmap", &https_args, 60) {
            info = parse_headers_output(&raw);
            parse_advanced_nse_output(&raw, &mut info);
            detect_technologies_from_headers(&mut info);
        }
    }

    // ── Phase 2: Hosting & SSL ──
    if config.mode == crate::cli::args::ScanMode::Fast {
        phase(2, 4, "Hosting & SSL Analysis (skipped on fast mode)");
    } else {
        phase(2, 4, "Hosting & SSL Analysis");
        let ssl_args = vec![
            "-Pn", "-p", port_str.as_str(), config.nmap_timing(),
            "--script", "ssl-enum-ciphers",
            hostname.as_str(),
        ];
        if let Ok(raw) = crate::utils::process::run_command("nmap", &ssl_args, 120) {
            let ssl_info = parse_ssl_output(&raw);
            info.ssl_tls_versions = ssl_info.ssl_tls_versions;
            info.ssl_weak_ciphers = ssl_info.ssl_weak_ciphers;
            info.ssl_cert_valid = ssl_info.ssl_cert_valid;
        }
    }

    // ── Phase 3: Technology & Paths ──
    phase(3, 4, "Technology Fingerprinting");
    if detect::check_tool("whatweb") {
        if let Ok(raw) = crate::utils::process::run_command("whatweb", &[hostname.as_str()], 30) {
            for tech in raw.split(',') {
                let t = tech.trim().to_string();
                if !t.is_empty() {
                    info.technologies.push(t);
                }
            }
        }
    } else if let Some(ref server) = info.server {
        info.technologies.push(format!("Server: {}", server));
    }

    let enum_args = vec![
        "-Pn", "-p", port_str.as_str(), config.nmap_timing(),
        "--script", "http-enum",
        hostname.as_str(),
    ];
    if let Ok(raw) = crate::utils::process::run_command("nmap", &enum_args, 60) {
        for line in raw.lines() {
            let line = line.trim();
            if line.starts_with("|_") {
                let clean = line.trim_start_matches("|_").trim();
                let path = clean.split(':').next().unwrap_or(clean);
                let path = path.trim().trim_end_matches('/');
                if !path.is_empty() && !info.interesting_paths.contains(&path.to_string()) {
                    info.interesting_paths.push(path.to_string());
                }
            }
        }
    }

    // ── Phase 4: Risk Assessment & Report ──
    phase(4, 4, "Risk Assessment & Report");
    let web_findings = generate_web_findings(&info);
    let has_high = web_findings.iter().any(|(_, s)| *s == RiskSeverity::High);
    let has_medium = web_findings.iter().any(|(_, s)| *s == RiskSeverity::Medium);

    let risk_level = if has_high {
        RiskLevel::High
    } else if has_medium {
        RiskLevel::Medium
    } else {
        RiskLevel::Low
    };

    let mut suggestions: Vec<Suggestion> = Vec::new();
    suggestions.push(Suggestion::new(
        format!("nikto -h {}", url), "high",
        "Nikto checks for known web vulnerabilities and misconfigurations",
    ));
    if detect::check_tool("gobuster") {
        suggestions.push(Suggestion::new(
            format!("gobuster dir -u {}/ -w /usr/share/wordlists/dirb/common.txt", url), "medium",
            "Directory brute-force reveals hidden paths; effectiveness depends on wordlist",
        ));
    }
    if detect::check_tool("nuclei") {
        suggestions.push(Suggestion::new(
            format!("nuclei -u {}", url), "high",
            "Nuclei uses curated templates for broad vulnerability coverage",
        ));
    }
    suggestions.push(Suggestion::new(
        format!("searchsploit {}", info.server.as_deref().unwrap_or("web")), "low",
        "Searchsploit results depend on exact version match",
    ));

    let has_missing_headers = info.security_headers.iter().any(|h| !h.present);
    if has_missing_headers {
        suggestions.push(Suggestion::new(
            "Review missing security headers — OWASP guide".to_string(), "medium",
            "Missing headers increase risk of XSS, clickjacking, and data leakage",
        ));
    }

    let finding_count = web_findings.len();
    let summary = if finding_count > 0 {
        format!(
            "Target exposes {} technologies with {} finding(s). {}.",
            info.technologies.len(),
            finding_count,
            info.cloud_provider.as_deref().unwrap_or("No CDN/WAF detected"),
        )
    } else {
        format!(
            "Target exposes {} technologies. No critical findings.",
            info.technologies.len(),
        )
    };

    let mode_str = match config.mode {
        crate::cli::args::ScanMode::Stealth => "stealth",
        crate::cli::args::ScanMode::Normal => "normal",
        crate::cli::args::ScanMode::Fast => "fast",
    };

    if config.json {
        json::print_web(
            &hostname, &url, &info, &web_findings, &suggestions,
            &risk_level, &summary, &timer, mode_str,
        );
    } else {
        print_web_report(
            &hostname, &url, &info, &web_findings,
            &suggestions, &risk_level, &summary, &timer,
        );
    }

    Ok(format!(
        "Scan completed in {}. {} finding(s).",
        timer.display_elapsed(),
        finding_count,
    ))
}
