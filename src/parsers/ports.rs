use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct PortInfo {
    pub number: u16,
    pub protocol: String,
    pub service: String,
}

pub fn parse_ports(raw: &str) -> Vec<PortInfo> {
    let mut ports = Vec::new();

    for line in raw.lines() {
        let line = line.trim();
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 3 {
            let port_proto = parts[0];
            let state = parts[1];

            if state == "open" && port_proto.contains('/') {
                if let Some((num, proto)) = port_proto.split_once('/') {
                    if let Ok(number) = num.parse::<u16>() {
                        let service = if parts.len() >= 3 { parts[2] } else { "unknown" };
                        ports.push(PortInfo {
                            number,
                            protocol: proto.to_string(),
                            service: service.to_string(),
                        });
                    }
                }
            }
        }
    }

    ports
}
