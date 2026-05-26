mod cli;
mod config;
mod flows;
mod parsers;
mod reports;
mod rules;
mod scanners;
mod utils;

use colored::Colorize;
use clap::Parser;
use cli::args::Args;
use config::ScanConfig;

fn main() -> anyhow::Result<()> {
    colored::control::set_override(true);
    let _ = colored::control::set_virtual_terminal(true);

    let args = Args::parse();
    let config = ScanConfig::new(args.stealth, args.fast, args.json);

    if !config.json {
        println!();
        println!("{} — Human Recon Engine", "NOIZZ".bright_purple().bold());
        println!();
    }

    let has_nmap = which::which("nmap").is_ok();
    if !has_nmap {
        if config.json {
            eprintln!("nmap not found");
        } else {
            println!("  {} nmap not found — install it first", "[!]".red().bold());
            println!("    > https://nmap.org/download.html");
        }
        println!();
        std::process::exit(1);
    }

    match args.command {
        cli::args::Commands::Quick => {
            flows::quick::run(&args.target, &config)?;
        }
        cli::args::Commands::Fetch => {
            flows::fetch::run(&args.target, &config)?;
        }
        cli::args::Commands::Web => {
            flows::web::run(&args.target, &config)?;
        }
        cli::args::Commands::WebDeep => {
            flows::web_deep::run(&args.target, &config)?;
        }
        cli::args::Commands::Deep => {
            flows::deep::run(&args.target, &config)?;
        }
    }

    Ok(())
}
