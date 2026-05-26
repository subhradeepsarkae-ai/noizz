use clap::Parser;

#[derive(Debug, Clone, Copy, PartialEq, clap::ValueEnum)]
pub enum ScanMode {
    Stealth,
    Normal,
    Fast,
}

#[derive(Debug, Clone, Copy, PartialEq, clap::ValueEnum)]
pub enum OutputFormat {
    Terminal,
    Json,
}

#[derive(Parser, Debug)]
#[command(
    name = "noizz",
    about = "Lightweight intent-driven recon assistant",
    version = "0.2.0",
)]
pub struct Args {
    /// Target IP address, domain, or URL
    pub target: String,

    #[command(subcommand)]
    pub command: Commands,

    /// Output as JSON (machine-readable) instead of terminal
    #[arg(long, global = true)]
    pub json: bool,

    /// Scan speed profile: stealth (slow/quiet), normal, or fast (aggressive/risky)
    #[arg(long, value_enum, default_value_t = ScanMode::Normal, global = true)]
    pub mode: ScanMode,
}

#[derive(clap::Subcommand, Debug)]
pub enum Commands {
    /// Fast port scan — top 100 ports in ~3s
    Quick,
    /// Service fingerprinting + risk mapping in ~30s
    Fetch,
    /// Website recon — cloud, SSL, headers, tech, interesting paths
    Web,
    /// Deep website recon — all of web + nikto + nuclei + gobuster
    #[command(name = "web-deep")]
    WebDeep,
    /// Full IP recon — all 65535 ports + OS + vulnerability scripts
    Deep,
}
