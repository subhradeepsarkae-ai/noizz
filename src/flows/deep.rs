use std::io::{self, Write};

use crate::config::ScanConfig;
use crate::parsers::os::{parse_deep_ports, parse_os_detection, parse_traceroute, DeepServiceInfo, OsInfo};
use crate::parsers::vulns::{parse_vuln_scripts, VulnFinding};
use crate::reports::terminal::print_deep_report;
use crate::reports::json;
use crate::utils::process::run_command;
use crate::utils::progress::{phase, ScanTimer};
use crate::utils::target::normalize;

fn mode_str(config: &ScanConfig) -> &'static str {
    match config.mode {
        crate::cli::args::ScanMode::Stealth => "stealth",
        crate::cli::args::ScanMode::Normal => "normal",
        crate::cli::args::ScanMode::Fast => "fast",
    }
}

pub fn run(target: &str, config: &ScanConfig) -> anyhow::Result<()> {
    if !config.json {
        println!();
        println!("{}", "DEEP RECON".bright_cyan().bold());
        println!();

        print!("  {} Deep scan may take several minutes. Continue? [Y/n]: ", "[!]".yellow());
        io::stdout().flush()?;
        let mut input = String::new();
        io::stdin().read_line(&mut input)?;
        let input = input.trim().to_lowercase();
        if input == "n" || input == "no" {
            println!("  Aborted.");
            println!();
            return Ok(());
        }
        println!();
    }

    let timer = ScanTimer::start();
    let target_info = normalize(target);
    let host = target_info.hostname;

    let mut all_services: Vec<DeepServiceInfo> = Vec::new();
    let mut os_info = OsInfo::default();
    let mut vuln_findings: Vec<VulnFinding> = Vec::new();
    let mut traceroute: Vec<String> = Vec::new();

    // Phase 1/4 — full port scan
    {
        phase(1, 4, &format!("Full port scan -p- on {}", host));

        let mut p1_args = vec!["-Pn", "-p-", config.nmap_timing()];
        if let Some(rate) = config.nmap_min_rate() {
            p1_args.push("--min-rate");
            p1_args.push(rate);
        }
        p1_args.push(&host);
        let output = run_command("nmap", &p1_args, 600_000)
            .map_err(|e| anyhow::anyhow!("{}", e))?;

        let ports: Vec<String> = output.lines()
            .filter(|l| l.contains("/tcp") && l.contains("open"))
            .filter_map(|l| l.split('/').next().map(|p| p.to_string()))
            .collect();

        if ports.is_empty() {
            if config.json {
                json::print_deep(&host, &[], &os_info, &[], &[],
                    &crate::rules::risks::RiskLevel::Low, &timer, mode_str(config));
            } else {
                println!("  {} No open ports found.", "[WARN]".yellow());
                print_deep_report(&host, &all_services, &os_info, &vuln_findings, &traceroute, &timer);
            }
            return Ok(());
        }

        let port_list = ports.join(",");
        let discovered: Vec<DeepServiceInfo> = parse_deep_ports(&output);
        for s in discovered {
            if !all_services.iter().any(|x| x.port == s.port) {
                all_services.push(s);
            }
        }

        // Phase 2/4 — -A scan
        phase(2, 4, &format!("Aggressive -A scan on detected ports"));
        let a_args = vec!["-Pn", "-A", config.nmap_timing(), "-p", &port_list, &host];
        let a_output = run_command("nmap", &a_args, 600_000)
            .map_err(|e| anyhow::anyhow!("{}", e))?;

        os_info = parse_os_detection(&a_output);
        traceroute = parse_traceroute(&a_output);

        let a_services = parse_deep_ports(&a_output);
        for s in a_services {
            if !all_services.iter().any(|x| x.port == s.port) {
                all_services.push(s);
            } else if let Some(existing) = all_services.iter_mut().find(|x| x.port == s.port) {
                if !s.product.is_empty() {
                    existing.product = s.product;
                    existing.version = s.version;
                    existing.extra_info = s.extra_info;
                }
            }
        }

        // Phase 3/4 — vuln scripts (skip on fast)
        if config.mode != crate::cli::args::ScanMode::Fast {
            phase(3, 4, "Vulnerability scripts (vuln,exploit)");
            let v_args = ["-Pn", config.nmap_timing(), "-p", &port_list, "--script", "vuln,exploit", &host];
            let vuln_output = run_command("nmap", &v_args, 600_000)
                .map_err(|e| anyhow::anyhow!("{}", e))?;
            vuln_findings = parse_vuln_scripts(&vuln_output);
        }
    }

    let risk = if vuln_findings.iter().any(|f| matches!(f.severity, crate::rules::risks::RiskSeverity::High)) {
        crate::rules::risks::RiskLevel::High
    } else if vuln_findings.iter().any(|f| matches!(f.severity, crate::rules::risks::RiskSeverity::Medium)) {
        crate::rules::risks::RiskLevel::Medium
    } else {
        crate::rules::risks::RiskLevel::Low
    };

    if config.json {
        json::print_deep(&host, &all_services, &os_info, &vuln_findings, &traceroute, &risk, &timer, mode_str(config));
    } else {
        print_deep_report(&host, &all_services, &os_info, &vuln_findings, &traceroute, &timer);
    }

    Ok(())
}

use colored::Colorize;
