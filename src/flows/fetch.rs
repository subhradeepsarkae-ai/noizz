use crate::parsers::ports::parse_ports;
use crate::parsers::services::parse_services;
use crate::reports::terminal::print_fetch_report;
use crate::rules::risks::{
    compute_risk_level, evaluate_services, generate_recommended_flow,
    generate_summary, suggest_next_steps, summarize_attack_surface,
};
use crate::scanners::nmap;
use crate::utils::detect;
use crate::utils::progress::{phase, ScanTimer};

pub fn run(target: &str) -> anyhow::Result<String> {
    let timer = ScanTimer::start();

    if !detect::check_tool("nmap") {
        anyhow::bail!("nmap is required for detailed scanning. Please install nmap.");
    }

    phase(1, 4, "Port Discovery");
    let raw_ports = crate::utils::process::run_command(
        "nmap",
        &["-Pn", "-F", "-T4", "--min-rate", "1000", target],
        180,
    )
    .map_err(|e| anyhow::anyhow!(e))?;

    let ports = parse_ports(&raw_ports);
    if ports.is_empty() {
        println!("  No open ports found.");
        return Ok(format!("Scan completed in {}", timer.display_elapsed()));
    }

    let port_list: String = ports
        .iter()
        .map(|p| p.number.to_string())
        .collect::<Vec<_>>()
        .join(",");

    phase(2, 4, "Service Fingerprinting");
    let raw_services = crate::utils::process::run_command(
        "nmap",
        &["-Pn", "-sV", "--version-light", "-T4", "-p", port_list.as_str(), target],
        300,
    )
    .map_err(|e| anyhow::anyhow!(e))?;

    let services = parse_services(&raw_services);

    phase(3, 4, "Targeted NSE Scripts");
    let scripts = nmap::build_adaptive_scripts(&services);
    if !scripts.is_empty() {
        let _ = crate::utils::process::run_command(
            "nmap",
            &["-Pn", "--script", scripts.as_str(), "-T4", "-p", port_list.as_str(), target],
            180,
        );
    }

    phase(4, 4, "Risk Correlation & Report");
    let findings = evaluate_services(&services);
    let risk_level = compute_risk_level(&findings);
    let attack_surface = summarize_attack_surface(&services);
    let flow = generate_recommended_flow(&services, &findings);
    let suggestions = suggest_next_steps(&services, &findings, target);
    let summary = generate_summary(target, &services, &findings, &risk_level);

    print_fetch_report(
        target,
        &services,
        &findings,
        &suggestions,
        &attack_surface,
        &flow,
        &risk_level,
        &summary,
        &timer,
    );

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
