/// Check if a tool is available on the system PATH.
pub fn check_tool(name: &str) -> bool {
    which::which(name).is_ok()
}
