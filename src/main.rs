mod cli;
mod flows;
mod parsers;
mod reports;
mod rules;
mod scanners;
mod utils;

use colored::Colorize;
use clap::Parser;
use cli::args::Args;

fn main() -> anyhow::Result<()> {
    colored::control::set_override(true);
    let _ = colored::control::set_virtual_terminal(true);

    println!();
    println!("{} — Human Recon Engine", "NOIZZ".bright_purple().bold());
    println!();

    let args = Args::parse();

    let has_nmap = which::which("nmap").is_ok();
    if !has_nmap {
        println!("  {} nmap not found — install it first", "[!]".red().bold());
        println!("    > https://nmap.org/download.html");
        println!();
        std::process::exit(1);
    }

    match args.command {
        cli::args::Commands::Quick => {
            flows::quick::run(&args.target)?;
        }
        cli::args::Commands::Fetch => {
            flows::fetch::run(&args.target)?;
        }
        cli::args::Commands::Web => {
            flows::web::run(&args.target)?;
        }
        cli::args::Commands::WebDeep => {
            flows::web_deep::run(&args.target)?;
        }
        cli::args::Commands::Deep => {
            flows::deep::run(&args.target)?;
        }
    }

    Ok(())
}
