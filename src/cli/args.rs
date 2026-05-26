use clap::Parser;

#[derive(Parser, Debug)]
#[command(
    name = "noizz",
    about = "Lightweight intent-driven recon assistant",
    version = "0.1.0",
)]
pub struct Args {
    /// Target IP address, domain, or URL
    pub target: String,

    #[command(subcommand)]
    pub command: Commands,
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
