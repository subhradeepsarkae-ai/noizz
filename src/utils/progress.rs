use std::time::Instant;
use colored::Colorize;

pub struct ScanTimer {
    start: Instant,
}

impl ScanTimer {
    pub fn start() -> Self {
        ScanTimer { start: Instant::now() }
    }

    pub fn elapsed_secs(&self) -> f64 {
        self.start.elapsed().as_secs_f64()
    }

    pub fn display_elapsed(&self) -> String {
        let secs = self.elapsed_secs();
        if secs < 60.0 {
            format!("{:.1}s", secs)
        } else {
            let mins = (secs / 60.0).floor();
            let rem = secs - (mins * 60.0);
            format!("{}m {:.0}s", mins, rem)
        }
    }
}

pub fn phase(current: u8, total: u8, label: &str) {
    eprintln!("[{}] Phase {}/{} → {}", ">".green(), current, total, label.bright_cyan().bold());
}
