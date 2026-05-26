use crate::parsers::services::ServiceInfo;

/// Build NSE scripts for web scanning (all web scripts).
pub fn build_web_scripts() -> String {
    let scripts = [
        "http-title",
        "http-headers",
        "http-server-header",
        "http-enum",
        "http-methods",
        "ssl-enum-ciphers",
        "ssl-cert",
    ];
    scripts.join(",")
}

/// Build targeted NSE script arguments based on detected services.
pub fn build_adaptive_scripts(services: &[ServiceInfo]) -> String {
    let mut scripts: Vec<&str> = Vec::new();

    for svc in services {
        match svc.service.as_str() {
            "http" | "https" => {
                scripts.push("http-title");
                scripts.push("http-headers");
                scripts.push("http-server-header");
            }
            "smb" | "microsoft-ds" | "netbios-ssn" => {
                scripts.push("smb-os-discovery");
                scripts.push("smb-protocols");
            }
            "ftp" => {
                scripts.push("ftp-anon");
            }
            "mysql" => {
                scripts.push("mysql-info");
            }
            "smtp" => {
                scripts.push("smtp-commands");
            }
            "pop3" => {
                scripts.push("pop3-capabilities");
            }
            "imap" => {
                scripts.push("imap-capabilities");
            }
            _ => {}
        }
    }

    scripts.sort();
    scripts.dedup();
    scripts.join(",")
}
