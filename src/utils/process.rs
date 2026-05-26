use std::process::Command;
use std::time::Duration;

pub fn run_command(cmd: &str, args: &[&str], timeout_secs: u64) -> Result<String, String> {
    let tool_path = which::which(cmd)
        .map_err(|_| format!("{} not found on PATH. Please install it.", cmd))?;

    let mut child = Command::new(&tool_path)
        .args(args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to spawn {}: {}", cmd, e))?;

    let deadline = Duration::from_secs(timeout_secs);
    let now = std::time::Instant::now();

    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let output = child.wait_with_output().map_err(|e| format!("IO error: {}", e))?;
                if status.success() {
                    return String::from_utf8(output.stdout)
                        .map_err(|e| format!("Invalid UTF-8: {}", e));
                } else {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    return Err(format!("{} failed: {}", cmd, stderr));
                }
            }
            Ok(None) => {
                if now.elapsed() > deadline {
                    let _ = child.kill();
                    return Err(format!("{} timed out after {}s", cmd, timeout_secs));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(format!("Error waiting for {}: {}", cmd, e)),
        }
    }
}
