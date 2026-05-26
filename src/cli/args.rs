use clap::Parser;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ScanMode {
    Stealth,
    Normal,
    Fast,
}

#[derive(Parser, Debug)]
#[command(
    name = "noizz",
    about = "Noizz — human recon engine with --json and --stealth/--fast",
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

    /// Slow scan with decoys and delays to evade IDS detection
    #[arg(long, global = true)]
    pub stealth: bool,

    /// Aggressive scan with T5 timing, skips heavy scripts (max speed)
    #[arg(long, global = true)]
    pub fast: bool,

    /// Balanced scan (default when neither --stealth nor --fast is set)
    #[arg(long, global = true)]
    pub normal: bool,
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
