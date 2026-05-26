use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct ServiceInfo {
    pub port: u16,
    pub protocol: String,
    pub service: String,
    pub product: String,
    pub version: String,
}

pub fn parse_services(raw: &str) -> Vec<ServiceInfo> {
    let mut services = Vec::new();

    for line in raw.lines() {
        let line = line.trim();
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }

        let port_proto = parts[0];
        let state = parts[1];

        if state != "open" || !port_proto.contains('/') {
            continue;
        }

        let service = parts[2];
        let version_str = parts[3..].join(" ");

        let (product, version) = split_product_version(service, &version_str);

        if let Some((num, proto)) = port_proto.split_once('/') {
            if let Ok(number) = num.parse::<u16>() {
                services.push(ServiceInfo {
                    port: number,
                    protocol: proto.to_string(),
                    service: service.to_string(),
                    product,
                    version,
                });
            }
        }
    }

    services
}

fn split_product_version(service: &str, raw: &str) -> (String, String) {
    let known_products = [
        ("ssh", "OpenSSH"),
        ("http", "Apache httpd"),
        ("http", "nginx"),
        ("http", "IIS"),
        ("mysql", "MySQL"),
        ("postgresql", "PostgreSQL"),
        ("mongodb", "MongoDB"),
        ("ftp", "vsftpd"),
        ("ftp", "ProFTPD"),
        ("smtp", "Postfix"),
        ("smtp", "Exim"),
        ("smtp", "Sendmail"),
    ];

    for (svc, known) in &known_products {
        if service == *svc && raw.to_lowercase().contains(known.to_lowercase().as_str()) {
            let start = raw.to_lowercase().find(known.to_lowercase().as_str()).unwrap();
            let rest = &raw[start + known.len()..];
            let version = clean_version(rest);
            return (known.to_string(), version);
        }
    }

    let first_word = raw.split_whitespace().next().unwrap_or("").to_string();
    let rest = raw.split_whitespace().skip(1).collect::<Vec<&str>>().join(" ");
    let version = if rest.is_empty() { String::new() } else { clean_version(&rest) };

    (first_word, version)
}

fn clean_version(raw: &str) -> String {
    let raw = raw.trim();
    let no_parens = raw.split('(').next().unwrap_or(raw).trim();
    let version_part: String = no_parens
        .split_whitespace()
        .take(3)
        .collect::<Vec<_>>()
        .join(" ");
    version_part.trim().to_string()
}
