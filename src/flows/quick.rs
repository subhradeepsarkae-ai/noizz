use crate::config::ScanConfig;
use crate::parsers::ports::parse_ports;
use crate::reports::terminal::print_quick_report;
use crate::reports::json;
use crate::utils::detect;
use crate::utils::progress::{phase, ScanTimer};

pub fn run(target: &str, config: &ScanConfig) -> anyhow::Result<String> {
    let timer = ScanTimer::start();

    let has_rustscan = detect::check_tool("rustscan");
    let has_nmap = detect::check_tool("nmap");

    if !has_rustscan && !has_nmap {
        anyhow::bail!("No scanner found. Please install rustscan or nmap.");
    }

    phase(1, 2, "Port Discovery");
    let raw_output = if has_rustscan {
        crate::utils::process::run_command(
            "rustscan",
            &["-a", target, "--", "-sV"],
            120,
        )
        .map_err(|e| anyhow::anyhow!(e))?
    } else {
        let mut nmap_args = vec!["-Pn", "-F", config.nmap_timing()];
        if let Some(rate) = config.nmap_min_rate() {
            nmap_args.push("--min-rate");
            nmap_args.push(rate);
        }
        nmap_args.push(target);
        crate::utils::process::run_command("nmap", &nmap_args, 120)
            .map_err(|e| anyhow::anyhow!(e))?
    };

    phase(2, 2, "Report Generation");
    let ports = parse_ports(&raw_output);

    if config.json {
        json::print_quick(target, &ports, &timer, mode_str(config));
    } else {
        print_quick_report(target, &ports, &timer);
    }

    Ok(format!("Scan completed in {}", timer.display_elapsed()))
}

fn mode_str(config: &ScanConfig) -> &'static str {
    match config.mode {
        crate::cli::args::ScanMode::Stealth => "stealth",
        crate::cli::args::ScanMode::Normal => "normal",
        crate::cli::args::ScanMode::Fast => "fast",
    }
}
