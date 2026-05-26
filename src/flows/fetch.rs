use crate::config::ScanConfig;
use crate::parsers::ports::parse_ports;
use crate::parsers::services::parse_services;
use crate::reports::terminal::print_fetch_report;
use crate::reports::json;
use crate::rules::risks::{
    compute_risk_level, evaluate_services, generate_recommended_flow,
    generate_summary, suggest_next_steps, summarize_attack_surface,
};
use crate::scanners::nmap;
use crate::utils::detect;
use crate::utils::progress::{phase, ScanTimer};

pub fn run(target: &str, config: &ScanConfig) -> anyhow::Result<String> {
    let timer = ScanTimer::start();

    if !detect::check_tool("nmap") {
        anyhow::bail!("nmap is required for detailed scanning. Please install nmap.");
    }

    phase(1, 4, "Port Discovery");
    let mut port_args = vec!["-Pn", "-F", config.nmap_timing()];
    if let Some(rate) = config.nmap_min_rate() {
        port_args.push("--min-rate");
        port_args.push(rate);
    }
    let raw_ports = crate::utils::process::run_command("nmap", &port_args, 180)
        .map_err(|e| anyhow::anyhow!(e))?;

    let ports = parse_ports(&raw_ports);
    if ports.is_empty() {
        if config.json {
            json::print_fetch(
                target, &[], &[], &[],
                &summarize_attack_surface(&[]), &[], &crate::rules::risks::RiskLevel::Low, "",
                &timer, "normal",
            );
        } else {
            println!("  No open ports found.");
        }
        return Ok(format!("Scan completed in {}", timer.display_elapsed()));
    }

    let port_list: String = ports
        .iter()
        .map(|p| p.number.to_string())
        .collect::<Vec<_>>()
        .join(",");

    phase(2, 4, "Service Fingerprinting");
    let svc_args = vec!["-Pn", "-sV", "--version-light", config.nmap_timing(), "-p", port_list.as_str(), target];
    let raw_services = crate::utils::process::run_command("nmap", &svc_args, 300)
        .map_err(|e| anyhow::anyhow!(e))?;

    let services = parse_services(&raw_services);

    phase(3, 4, "Targeted NSE Scripts");
    let scripts = nmap::build_adaptive_scripts(&services);
    if !scripts.is_empty() && config.mode != crate::cli::args::ScanMode::Fast {
        let nse_args = vec!["-Pn", "--script", scripts.as_str(), config.nmap_timing(), "-p", port_list.as_str(), target];
        let _ = crate::utils::process::run_command("nmap", &nse_args, 180);
    }

    phase(4, 4, "Risk Correlation & Report");
    let findings = evaluate_services(&services);
    let risk_level = compute_risk_level(&findings);
    let attack_surface = summarize_attack_surface(&services);
    let flow = generate_recommended_flow(&services, &findings);
    let suggestions = suggest_next_steps(&services, &findings, target);
    let summary = generate_summary(target, &services, &findings, &risk_level);

    let mode_str = match config.mode {
        crate::cli::args::ScanMode::Stealth => "stealth",
        crate::cli::args::ScanMode::Normal => "normal",
        crate::cli::args::ScanMode::Fast => "fast",
    };

    if config.json {
        json::print_fetch(
            target, &services, &findings, &suggestions,
            &attack_surface, &flow, &risk_level, &summary,
            &timer, mode_str,
        );
    } else {
        print_fetch_report(
            target, &services, &findings, &suggestions,
            &attack_surface, &flow, &risk_level, &summary, &timer,
        );
    }

    let high_count = findings.iter().filter(|f| f.severity == crate::rules::risks::RiskSeverity::High).count();
    let total = findings.len();

    let result = if high_count > 0 {
        format!(
            "Scan completed in {}. {} service(s), {} finding(s) ({} high)",
            timer.display_elapsed(),
            services.len(),
            total,
            high_count,
        )
    } else if total > 0 {
        format!(
            "Scan completed in {}. {} service(s), {} finding(s)",
            timer.display_elapsed(),
            services.len(),
            total,
        )
    } else {
        format!(
            "Scan completed in {}. {} service(s), no risks identified",
            timer.display_elapsed(),
            services.len(),
        )
    };

    Ok(result)
}
