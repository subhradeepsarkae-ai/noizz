use serde::Serialize;
use crate::rules::risks::RiskSeverity;

#[derive(Debug, Clone, Serialize)]
pub struct SecurityHeader {
    pub name: String,
    pub present: bool,
    pub value: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct WebInfo {
    pub title: Option<String>,
    pub server: Option<String>,
    pub cloud_provider: Option<String>,
    pub waf_detected: bool,
    pub technologies: Vec<String>,
    pub security_headers: Vec<SecurityHeader>,
    pub ssl_cert_valid: Option<String>,
    pub ssl_tls_versions: Vec<String>,
    pub ssl_weak_ciphers: bool,
    pub interesting_paths: Vec<String>,
    pub raw_headers: String,
    pub http_methods: Vec<String>,
    pub dangerous_methods: Vec<String>,
    pub framework: Option<String>,
    pub cms: Option<String>,
    pub backup_files: Vec<String>,
    pub error_pages: Vec<String>,
    pub generator: Option<String>,
}

pub fn empty_web_info() -> WebInfo {
    WebInfo {
        title: None,
        server: None,
        cloud_provider: None,
        waf_detected: false,
        technologies: Vec::new(),
        security_headers: Vec::new(),
        ssl_cert_valid: None,
        ssl_tls_versions: Vec::new(),
        ssl_weak_ciphers: false,
        interesting_paths: Vec::new(),
        raw_headers: String::new(),
        http_methods: Vec::new(),
        dangerous_methods: Vec::new(),
        framework: None,
        cms: None,
        backup_files: Vec::new(),
        error_pages: Vec::new(),
        generator: None,
    }
}

/// Parse HTTP headers output from nmap http-headers script.
pub fn parse_headers_output(raw: &str) -> WebInfo {
    let mut info = empty_web_info();
    let mut headers = Vec::new();

    for line in raw.lines() {
        let line = line.trim();

        if line.starts_with("|_http-title:") {
            let title = line.strip_prefix("|_http-title:").unwrap_or("").trim();
            if !title.is_empty() && title != " " {
                info.title = Some(title.to_string());
            }
        }

        if line.starts_with("|_http-server-header:") {
            let server = line.strip_prefix("|_http-server-header:").unwrap_or("").trim();
            if !server.is_empty() {
                info.server = Some(server.to_string());
            }
        }

        if line.starts_with("| ") && line.contains(':') {
            let hdr_line = line.strip_prefix("| ").unwrap_or("").trim();
            let hdr_lower = hdr_line.to_lowercase();

            let known_cloud = [
                ("cloudflare", "Cloudflare"),
                ("cloudfront", "AWS CloudFront"),
                ("akamai", "Akamai"),
                ("sucuri", "Sucuri WAF"),
                ("incapsula", "Incapsula"),
                ("fastly", "Fastly"),
            ];

            for (key, name) in &known_cloud {
                if hdr_line.to_lowercase().contains(key) {
                    info.cloud_provider = Some(name.to_string());
                }
                if hdr_lower.contains("cf-ray") || hdr_lower.contains("cf-cache-status") {
                    info.cloud_provider = Some("Cloudflare".to_string());
                }
                if hdr_lower.contains("x-sucuri") || hdr_lower.contains("x-sucuri-id") {
                    info.cloud_provider = Some("Sucuri WAF".to_string());
                }
            }

            if let Some((name, value)) = hdr_line.split_once(':') {
                let hdr_name = name.trim().to_string();
                let hdr_value = value.trim().to_string();
                let check_headers = [
                    "X-Frame-Options", "X-Content-Type-Options", "X-XSS-Protection",
                    "Strict-Transport-Security", "Content-Security-Policy",
                    "Referrer-Policy", "Permissions-Policy",
                ];

                if check_headers.iter().any(|h| hdr_name.eq_ignore_ascii_case(h)) {
                    headers.push(SecurityHeader {
                        name: hdr_name,
                        present: !hdr_value.is_empty(),
                        value: hdr_value,
                    });
                }
            }
        }

        if line.contains("x-powered-by") || line.contains("X-Powered-By") {
            let val = line.split(':').nth(1).unwrap_or("").trim();
            if !val.is_empty() {
                info.technologies.push(format!("X-Powered-By: {}", val));
            }
        }
    }

    info.raw_headers = raw.to_string();
    info.security_headers = headers;

    if let Some(ref server) = info.server {
        let srv_lower = server.to_lowercase();
        if srv_lower.contains("cloudflare") {
            info.cloud_provider = Some("Cloudflare".to_string());
        }
        if srv_lower.contains("akamai") {
            info.cloud_provider = Some("Akamai".to_string());
        }
    }

    info
}

/// Parse advanced NSE script output (http-methods, http-devframework, http-generator, etc.)
pub fn parse_advanced_nse_output(raw: &str, info: &mut WebInfo) {
    for line in raw.lines() {
        let line = line.trim();

        if line.contains("http-methods") {
            continue;
        }

        if line.starts_with("|_http-methods:") {
            let methods_str = line.strip_prefix("|_http-methods:").unwrap_or("").trim();
            if methods_str.contains("No Allow header") {
                continue;
            }
            for method in methods_str.split_whitespace() {
                let m = method.trim_matches(',').trim().to_string();
                if !m.is_empty() && !info.http_methods.contains(&m) {
                    info.http_methods.push(m.clone());
                    let dangerous = ["PUT", "DELETE", "TRACE", "CONNECT", "PATCH", "OPTIONS"];
                    if dangerous.iter().any(|d| d.eq_ignore_ascii_case(&m)) {
                        info.dangerous_methods.push(m);
                    }
                }
            }
        }

        if line.starts_with("|_http-devframework:") {
            let fw = line.strip_prefix("|_http-devframework:").unwrap_or("").trim().to_string();
            if !fw.is_empty() && fw != " " && !fw.contains("Couldn't determine") {
                info.framework = Some(fw);
                info.technologies.push(format!("Framework: {}", info.framework.as_ref().unwrap()));
            }
        }

        if line.starts_with("|_http-generator:") {
            let generator = line.strip_prefix("|_http-generator:").unwrap_or("").trim().to_string();
            if !generator.is_empty() && generator != " " {
                info.generator = Some(generator.clone());
                let gen_lower = generator.to_lowercase();
                if gen_lower.contains("wordpress") {
                    info.cms = Some("WordPress".into());
                } else if gen_lower.contains("drupal") {
                    info.cms = Some("Drupal".into());
                } else if gen_lower.contains("joomla") {
                    info.cms = Some("Joomla".into());
                } else if gen_lower.contains("magento") {
                    info.cms = Some("Magento".into());
                } else if gen_lower.contains("shopify") {
                    info.cms = Some("Shopify".into());
                } else if gen_lower.contains("wix") {
                    info.cms = Some("Wix".into());
                } else if gen_lower.contains("ghost") {
                    info.cms = Some("Ghost".into());
                } else if gen_lower.contains("jekyll") {
                    info.cms = Some("Jekyll".into());
                } else if gen_lower.contains("hugo") {
                    info.cms = Some("Hugo".into());
                }
                if info.cms.is_some() {
                    info.technologies.push(format!("CMS: {}", info.cms.as_ref().unwrap()));
                }
            }
        }

        if line.starts_with("|_http-config-backup:") {
            let backup = line.strip_prefix("|_http-config-backup:").unwrap_or("").trim().to_string();
            if !backup.is_empty() && backup != " " && !backup.contains("No backup files") {
                info.backup_files.push(backup.clone());
                info.interesting_paths.push(backup);
            }
        }

        if line.starts_with("|_http-errors:") {
            let err = line.strip_prefix("|_http-errors:").unwrap_or("").trim().to_string();
            if !err.is_empty() && err != " " && !err.contains("No error") {
                info.error_pages.push(err);
            }
        }

        if line.starts_with("|_http-favicon:") {
            let fav = line.strip_prefix("|_http-favicon:").unwrap_or("").trim().to_string();
            if !fav.is_empty() && fav != " " && !fav.contains("Unknown") {
                info.technologies.push(format!("Favicon: {}", fav));
            }
        }

        if line.starts_with("|_http-ls:") {
            let ls = line.strip_prefix("|_http-ls:").unwrap_or("").trim().to_string();
            if !ls.is_empty() && ls != " " && !ls.contains("No directory listing") {
                info.interesting_paths.push(format!("[DIR LISTING] {}", ls));
            }
        }

        if line.starts_with("|_http-php-version:") {
            let phpver = line.strip_prefix("|_http-php-version:").unwrap_or("").trim().to_string();
            if !phpver.is_empty() && phpver != " " && !phpver.contains("Couldn't determine") {
                info.technologies.push(format!("PHP Version: {}", phpver));
            }
        }
    }
}

/// Built-in tech detection from headers (fallback when whatweb isn't available)
pub fn detect_technologies_from_headers(info: &mut WebInfo) {
    let headers = info.raw_headers.to_lowercase();

    let tech_patterns: Vec<(&str, &str)> = vec![
        ("x-powered-by: php", "PHP"),
        ("x-powered-by: asp.net", "ASP.NET"),
        ("x-powered-by: express", "Express"),
        ("x-powered-by: python", "Python"),
        ("x-powered-by: ruby", "Ruby"),
        ("x-powered-by: java", "Java"),
        ("x-aspnet-version", "ASP.NET"),
        ("x-aspnetmvc-version", "ASP.NET MVC"),
        ("x-drupal-cache", "Drupal"),
        ("x-drupal-dynamic-cache", "Drupal"),
        ("x-varnish", "Varnish"),
        ("x-generator: drupal", "Drupal"),
        ("x-generator: wordpress", "WordPress"),
        ("x-generator: joomla", "Joomla"),
        ("x-joomla-cache", "Joomla"),
        ("x-magento", "Magento"),
        ("x-magento-cache", "Magento"),
        ("x-woocommerce", "WooCommerce"),
        ("x-wix", "Wix"),
        ("x-shopify", "Shopify"),
        ("x-ghost", "Ghost"),
        ("x-sendgrid", "SendGrid"),
        ("x-django", "Django"),
        ("x-rack-cache", "Ruby on Rails"),
        ("x-rails", "Ruby on Rails"),
        ("x-laravel", "Laravel"),
        ("x-symfony", "Symfony"),
        ("x-cake", "CakePHP"),
        ("x-codeigniter", "CodeIgniter"),
        ("x-yii", "Yii"),
        ("x-nginx", "Nginx"),
        ("x-nginx-proxy", "Nginx"),
        ("x-ratelimit", "Rate Limited"),
        ("server: nginx", "Nginx"),
        ("server: apache", "Apache httpd"),
        ("server: iis", "IIS"),
        ("server: gws", "Google Web Server"),
        ("server: ecws", "ECWS (Eisoft)"),
        ("server: openresty", "OpenResty"),
        ("server: caddy", "Caddy"),
        ("server: lighttpd", "Lighttpd"),
        ("server: litespeed", "LiteSpeed"),
        ("server: tomcat", "Tomcat"),
        ("server: jetty", "Jetty"),
        ("server: wildfly", "WildFly"),
        ("server: netlify", "Netlify"),
        ("server: vercel", "Vercel"),
        ("server: github.com", "GitHub Pages"),
        ("server: cloudflare-nginx", "Cloudflare"),
        ("via: 1.1 varnish", "Varnish"),
        ("x-cache: hit", "CDN Cache"),
        ("x-cache: miss", "CDN Cache"),
        ("cf-ray", "Cloudflare"),
        ("cf-cache-status", "Cloudflare"),
        ("x-sucuri", "Sucuri WAF"),
        ("x-sucuri-id", "Sucuri WAF"),
        ("server: cloudfront", "AWS CloudFront"),
        ("x-amz-cf-id", "AWS CloudFront"),
        ("x-amz-cf-pop", "AWS CloudFront"),
    ];

    for (pattern, tech_name) in &tech_patterns {
        if headers.contains(pattern) {
            let entry = format!("Detected: {}", tech_name);
            if !info.technologies.contains(&entry) {
                info.technologies.push(entry);
            }
        }
    }
}

/// Parse SSL output from nmap ssl-enum-ciphers script.
pub fn parse_ssl_output(raw: &str) -> WebInfo {
    let mut info = WebInfo::default();

    for line in raw.lines() {
        let line = line.trim();

        if line.contains("TLSv1.0") || line.contains("TLS 1.0") {
            info.ssl_tls_versions.push("TLS 1.0".to_string());
        }
        if line.contains("TLSv1.1") || line.contains("TLS 1.1") {
            info.ssl_tls_versions.push("TLS 1.1".to_string());
        }
        if line.contains("TLSv1.2") || line.contains("TLS 1.2") {
            info.ssl_tls_versions.push("TLS 1.2".to_string());
        }
        if line.contains("TLSv1.3") || line.contains("TLS 1.3") {
            info.ssl_tls_versions.push("TLS 1.3".to_string());
        }

        if line.contains("weak") || line.contains("WEAK") {
            info.ssl_weak_ciphers = true;
        }

        if line.contains("certificate") || line.contains("Certificate") {
            if line.contains("valid") || line.to_lowercase().contains("not yet valid") || line.to_lowercase().contains("expired") {
                info.ssl_cert_valid = Some(line.to_string());
            }
        }
    }

    info
}

/// Generate web findings from parsed information.
pub fn generate_web_findings(info: &WebInfo) -> Vec<(String, RiskSeverity)> {
    let mut findings = Vec::new();

    for h in &info.security_headers {
        if !h.present || h.value.is_empty() {
            findings.push((
                format!("Missing {} security header", h.name),
                RiskSeverity::Medium,
            ));
        }
    }

    if info.waf_detected {
        findings.push(("WAF detected — may block deeper scanning".into(), RiskSeverity::Low));
    }

    if info.ssl_weak_ciphers {
        findings.push(("Weak SSL/TLS ciphers detected".into(), RiskSeverity::High));
    }

    if !info.ssl_tls_versions.is_empty() {
        for ver in &info.ssl_tls_versions {
            if ver == "TLS 1.0" || ver == "TLS 1.1" {
                findings.push((
                    format!("Deprecated {} protocol enabled", ver),
                    RiskSeverity::Medium,
                ));
            }
        }
    }

    if let Some(ref cert) = info.ssl_cert_valid {
        if cert.to_lowercase().contains("expired") {
            findings.push(("SSL certificate has expired".into(), RiskSeverity::High));
        }
    }

    if !info.dangerous_methods.is_empty() {
        let methods = info.dangerous_methods.join(", ");
        findings.push((
            format!("Dangerous HTTP methods allowed: {}", methods),
            RiskSeverity::Medium,
        ));
    }

    if !info.backup_files.is_empty() {
        let count = info.backup_files.len();
        findings.push((
            format!("{} backup/config file(s) exposed", count),
            RiskSeverity::Medium,
        ));
    }

    if !info.error_pages.is_empty() {
        let count = info.error_pages.len();
        findings.push((
            format!("{} error page(s) may leak information", count),
            RiskSeverity::Low,
        ));
    }

    findings
}

/// Parse combined nmap output from web scripts (http-title, http-headers, http-server-header, ssl-enum-ciphers, ssl-cert, http-enum).
pub fn parse_web_nmap_output(output: &str, _port: u16, _url: &str) -> WebInfo {
    let mut info = empty_web_info();
    let mut in_enum = false;
    let mut in_ssl = false;
    let mut headers_section = String::new();
    let mut ssl_section = String::new();

    for line in output.lines() {
        let t = line.trim();

        if t.ends_with("/tcp") && t.contains("open") {
            if t.to_lowercase().contains("ssl") || t.to_lowercase().contains("https") {
                in_ssl = true;
            }
            continue;
        }

        if t.contains("http-headers") {
            in_enum = false;
            continue;
        }

        if t.contains("http-enum") {
            in_enum = true;
            continue;
        }

        if t.contains("ssl-enum-ciphers") || t.contains("ssl-cert") {
            in_ssl = true;
            continue;
        }

        if in_enum && (t.starts_with("| ") || t.starts_with("|_")) {
            let clean = t.trim_start_matches("| ").trim_start_matches("|_").trim();
            if clean.contains('/') || clean.starts_with('/') {
                let path = if clean.starts_with('/') {
                    clean.to_string()
                } else {
                    format!("/{}", clean)
                };
                info.interesting_paths.push(path);
            }
            continue;
        }

        if in_enum && !t.starts_with("|") {
            in_enum = false;
        }

        // Collect header lines for parsing
        if t.starts_with("| ") || t.starts_with("|_") {
            headers_section.push_str(line);
            headers_section.push('\n');
        }

        // SSL section
        if in_ssl && (t.starts_with("| ") || t.starts_with("|_")) {
            ssl_section.push_str(line);
            ssl_section.push('\n');
        }
    }

    // Parse headers
    let header_info = parse_headers_output(&headers_section);
    info.title = header_info.title;
    info.server = header_info.server;
    info.cloud_provider = header_info.cloud_provider;
    info.waf_detected = header_info.waf_detected;
    info.security_headers = header_info.security_headers;
    info.raw_headers = header_info.raw_headers;

    // Parse advanced NSE scripts
    parse_advanced_nse_output(&headers_section, &mut info);

    // Run built-in tech detection
    detect_technologies_from_headers(&mut info);

    // Parse SSL
    let ssl_info = parse_ssl_output(&ssl_section);
    info.ssl_tls_versions = ssl_info.ssl_tls_versions;
    info.ssl_weak_ciphers = ssl_info.ssl_weak_ciphers;
    info.ssl_cert_valid = ssl_info.ssl_cert_valid;

    // Extract browser URL for convenience
    if info.title.is_none() {
        for line in output.lines() {
            let t = line.trim();
            if t.contains("|_http-title:")
                || (t.contains("http-title") && t.contains("|_"))
            {
                let title = t.split(':').last().unwrap_or("").trim().to_string();
                if !title.is_empty() {
                    info.title = Some(title);
                    break;
                }
            }
        }
    }

    info
}

impl Default for WebInfo {
    fn default() -> Self {
        empty_web_info()
    }
}
