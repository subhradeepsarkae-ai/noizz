use crate::config::ScanConfig;
use crate::parsers::os::DeepServiceInfo;
use crate::parsers::vulns::{parse_nikto_output, parse_nuclei_output, VulnFinding};
use crate::reports::terminal::print_web_deep_report;
use crate::reports::json;
use crate::scanners::nmap::build_web_scripts;
use crate::utils::detect::check_tool;
use crate::utils::process::run_command;
use crate::utils::progress::{phase, ScanTimer};
use crate::utils::target::normalize;

struct ToolStatus {
    whatweb: bool,
    gobuster: bool,
    nikto: bool,
    nuclei: bool,
}

fn check_tools() -> ToolStatus {
    ToolStatus {
        whatweb: check_tool("whatweb"),
        gobuster: check_tool("gobuster"),
        nikto: check_tool("nikto"),
        nuclei: check_tool("nuclei"),
    }
}

fn mode_str(config: &ScanConfig) -> &'static str {
    match config.mode {
        crate::cli::args::ScanMode::Stealth => "stealth",
        crate::cli::args::ScanMode::Normal => "normal",
        crate::cli::args::ScanMode::Fast => "fast",
    }
}

pub fn run(target: &str, config: &ScanConfig) -> anyhow::Result<()> {
    let timer = ScanTimer::start();
    let target_info = normalize(target);
    let host = target_info.hostname;
    let port = target_info.port.unwrap_or(80);
    let proto = if port == 443 || port == 8443 { "https" } else { "http" };
    let url = format!("{}://{}:{}", proto, host, port);

    println!();
    println!("{}", "WEB DEEP RECON".bright_cyan().bold());

    let tools = check_tools();
    let mut all_web_info;
    let mut all_services: Vec<DeepServiceInfo> = Vec::new();
    let mut nikto_findings: Vec<VulnFinding> = Vec::new();
    let mut nuclei_findings: Vec<VulnFinding> = Vec::new();
    let mut gobuster_paths: Vec<String> = Vec::new();

    // Phase 1/6 — nmap web scripts
    {
        phase(1, 6, &format!("Nmap web scripts on {}:{}", host, port));
        let web_scripts = build_web_scripts();
        let nmap_output = run_command(
            "nmap",
            &["-Pn", config.nmap_timing(), "-p", &port.to_string(), "--script", &web_scripts, &host],
            120_000,
        ).map_err(|e| anyhow::anyhow!("{}", e))?;

        all_web_info = crate::parsers::web::parse_web_nmap_output(&nmap_output, port, &url);

        let svc_lines: Vec<&str> = nmap_output.lines()
            .filter(|l| l.contains("/tcp") && l.contains("open"))
            .collect();
        for line in svc_lines {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 4 {
                let port_str = parts[0].split('/').next().unwrap_or("0");
                if let Ok(p) = port_str.parse::<u16>() {
                    all_services.push(DeepServiceInfo {
                        port: p,
                        protocol: "tcp".into(),
                        service: parts[2].into(),
                        product: String::new(),
                        version: String::new(),
                        extra_info: String::new(),
                    });
                }
            }
        }
    }

    // Phase 2/6 — whatweb
    {
        phase(2, 6, "whatweb tech fingerprinting");
        if tools.whatweb {
            // whatweb expects URL, not host
            let target_url = format!("{}:{}", host, port);
            let output = run_command(
                "whatweb",
                &["--color=never", "-a", "3", &target_url],
                60_000,
            );
            if let Ok(output) = output {
                let techs: Vec<String> = output.lines()
                    .filter_map(|l| {
                        let t = l.trim();
                        if t.contains(&host) && t.len() > 20 {
                            Some(t.to_string())
                        } else {
                            None
                        }
                    })
                    .collect();
                for tech_line in &techs {
                    if let Some(info_part) = tech_line.split('[').nth(1) {
                        let entries: Vec<&str> = info_part.split(", ").collect();
                        for entry in entries {
                            let entry_clean = entry.trim_end_matches(']').trim().to_string();
                            if !entry_clean.is_empty() && !all_web_info.technologies.contains(&entry_clean) {
                                all_web_info.technologies.push(entry_clean);
                            }
                        }
                    }
                }
            } else {
                println!("  {} whatweb failed or timed out", "[SKIP]".yellow());
            }
        } else {
            println!("  {} whatweb not installed", "[SKIP]".yellow());
        }
    }

    // Phase 3/6 — http-enum interesting paths
    {
        phase(3, 6, "Nmap http-enum paths");
        let enum_output = run_command(
            "nmap",
            &["-Pn", config.nmap_timing(), "-p", &port.to_string(), "--script", "http-enum", &host],
            90_000,
        );
        if let Ok(output) = enum_output {
            let mut in_enum = false;
            for line in output.lines() {
                let t = line.trim();
                if t.contains("http-enum") {
                    in_enum = true;
                    continue;
                }
                if in_enum {
                    if t.starts_with("| ") || t.starts_with("|_") {
                        let clean = t.trim_start_matches("| ").trim_start_matches("|_").trim();
                        if !clean.is_empty()
                            && !clean.starts_with("http-enum:")
                            && !clean.contains("paths:")
                        {
                            let path_str = clean.trim_start_matches('/');
                            let display = format!("/{}", path_str);
                            if !all_web_info.interesting_paths.contains(&display) {
                                all_web_info.interesting_paths.push(display);
                            }
                        }
                    } else {
                        in_enum = false;
                    }
                }
            }
        }
    }

    // Phase 4/6 — gobuster
    {
        phase(4, 6, "gobuster directory brute force");
        if tools.gobuster {
            let wordlist = find_wordlist();

            if !wordlist.is_empty() {
                let target_url = format!("{}://{}:{}/", proto, host, port);
                let output = run_command(
                    "gobuster",
                    &["dir", "-u", &target_url, "-w", &wordlist, "-t", "20", "-q"],
                    120_000,
                );
                if let Ok(output) = output {
                    for line in output.lines() {
                        let t = line.trim();
                        let is_status = t.contains("Status: 2")
                            || t.contains("Status: 3")
                            || t.contains("Status: 403");
                        if t.starts_with("/") && is_status {
                            let path = t.split_whitespace().next().unwrap_or("").to_string();
                            if !path.is_empty() && !all_web_info.interesting_paths.contains(&path) {
                                gobuster_paths.push(path);
                            }
                        }
                    }
                }
            } else {
                println!("  {} no wordlist found, skipping gobuster", "[SKIP]".yellow());
            }
        } else {
            println!("  {} gobuster not installed", "[SKIP]".yellow());
        }
    }

    // Phase 5/6 — nikto
    {
        phase(5, 6, "nikto web vulnerability scan");
        if tools.nikto {
            let host_str = if proto == "https" {
                host.clone()
            } else {
                format!("{}://{}", proto, host)
            };
            let output = run_command(
                "nikto",
                &["-h", &host_str, "-p", &port.to_string(), "-ssl", "-Format", "text", "-nointeractive"],
                120_000,
            );
            if let Ok(output) = output {
                nikto_findings = parse_nikto_output(&output);
            }
        } else {
            println!("  {} nikto not installed", "[SKIP]".yellow());
        }
    }

    // Phase 6/6 — nuclei
    {
        phase(6, 6, "nuclei template scanning");
        if tools.nuclei {
            let target_url = format!("{}://{}:{}", proto, host, port);
            let output = run_command(
                "nuclei",
                &["-u", &target_url, "-silent", "-no-color"],
                180_000,
            );
            if let Ok(output) = output {
                nuclei_findings = parse_nuclei_output(&output);
            }
        } else {
            println!("  {} nuclei not installed", "[SKIP]".yellow());
        }
    }

    for path in &gobuster_paths {
        if !all_web_info.interesting_paths.contains(path) {
            all_web_info.interesting_paths.push(path.clone());
        }
    }

    if config.json {
        json::print_web_deep(
            &host, &url, &all_web_info, &all_services,
            &nikto_findings, &nuclei_findings, &gobuster_paths,
            &timer, mode_str(config),
        );
    } else {
        print_web_deep_report(
            &host, &url, &all_web_info, &all_services,
            &nikto_findings, &nuclei_findings, &gobuster_paths, &timer,
        );
    }

    Ok(())
}

use colored::Colorize;

fn find_wordlist() -> String {
    let candidates = [
        "/usr/share/wordlists/dirb/common.txt",
        "/usr/share/dirb/wordlists/common.txt",
        "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt",
        "/opt/homebrew/share/wordlists/dirb/common.txt",
        "/opt/homebrew/opt/dirb/wordlists/common.txt",
        "C:\\Tools\\wordlists\\dirb\\common.txt",
        "C:\\wordlists\\dirb\\common.txt",
    ];
    for path in &candidates {
        if std::path::Path::new(path).exists() {
            return path.to_string();
        }
    }
    String::new()
}
