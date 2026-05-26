#[derive(Debug, Clone)]
pub struct NormalizedTarget {
    pub hostname: String,
    pub port: Option<u16>,
}

/// Normalize a user-provided target into a clean hostname + optional port.
/// Handles: bare IP, domain, http://, https://, with/without port and paths.
pub fn normalize(raw: &str) -> NormalizedTarget {
    let raw = raw.trim();

    let stripped = if let Some(rest) = raw.strip_prefix("https://") {
        rest
    } else if let Some(rest) = raw.strip_prefix("http://") {
        rest
    } else {
        raw
    };

    let no_path = stripped.split('/').next().unwrap_or(stripped);

    if let Some((host, port_str)) = no_path.rsplit_once(':') {
        if let Ok(port) = port_str.parse::<u16>() {
            return NormalizedTarget {
                hostname: host.to_string(),
                port: Some(port),
            };
        }
    }

    NormalizedTarget {
        hostname: no_path.to_string(),
        port: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bare_ip() {
        let n = normalize("10.10.10.5");
        assert_eq!(n.hostname, "10.10.10.5");
        assert!(n.port.is_none());
    }

    #[test]
    fn test_bare_domain() {
        let n = normalize("scanme.nmap.org");
        assert_eq!(n.hostname, "scanme.nmap.org");
        assert!(n.port.is_none());
    }

    #[test]
    fn test_https_url() {
        let n = normalize("https://opendev.website");
        assert_eq!(n.hostname, "opendev.website");
        assert!(n.port.is_none());
    }

    #[test]
    fn test_https_url_with_port() {
        let n = normalize("https://opendev.website:8443");
        assert_eq!(n.hostname, "opendev.website");
        assert_eq!(n.port, Some(8443));
    }

    #[test]
    fn test_https_url_with_path() {
        let n = normalize("https://opendev.website/admin");
        assert_eq!(n.hostname, "opendev.website");
        assert!(n.port.is_none());
    }

    #[test]
    fn test_http_ip_with_port() {
        let n = normalize("http://10.10.10.5:8080");
        assert_eq!(n.hostname, "10.10.10.5");
        assert_eq!(n.port, Some(8080));
    }
}
