use crate::cli::args::ScanMode;

#[derive(Debug, Clone)]
pub struct ScanConfig {
    pub mode: ScanMode,
    pub json: bool,
}

impl ScanConfig {
    pub fn new(mode: ScanMode, json: bool) -> Self {
        Self { mode, json }
    }

    pub fn nmap_timing(&self) -> &str {
        match self.mode {
            ScanMode::Stealth => "-T2",
            ScanMode::Normal => "-T4",
            ScanMode::Fast => "-T5",
        }
    }

    pub fn nmap_min_rate(&self) -> Option<&str> {
        match self.mode {
            ScanMode::Stealth => None,
            ScanMode::Normal => Some("1000"),
            ScanMode::Fast => Some("5000"),
        }
    }

    pub fn nmap_max_retries(&self) -> Option<&str> {
        match self.mode {
            ScanMode::Stealth => Some("3"),
            ScanMode::Normal => None,
            ScanMode::Fast => Some("1"),
        }
    }

    pub fn host_timeout(&self) -> Option<&str> {
        match self.mode {
            ScanMode::Stealth => Some("30m"),
            ScanMode::Normal => None,
            ScanMode::Fast => Some("5m"),
        }
    }

    pub fn use_decoys(&self) -> bool {
        self.mode == ScanMode::Stealth
    }
}
