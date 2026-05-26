use serde::Serialize;
use crate::parsers::ports::PortInfo;
use crate::parsers::services::ServiceInfo;
use crate::parsers::os::{DeepServiceInfo, OsInfo};
use crate::parsers::vulns::VulnFinding;
use crate::parsers::web::WebInfo;
use crate::rules::risks::{RiskFinding, RiskLevel, AttackSurface, FlowStep, Suggestion};
use crate::utils::progress::ScanTimer;

#[derive(Serialize)]
pub struct ScanMeta {
    pub target: String,
    pub noizz_version: &'static str,
    pub timestamp: String,
    pub duration_secs: u64,
    pub flow: &'static str,
    pub mode: &'static str,
}

fn make_meta(target: &str, flow: &'static str, timer: &ScanTimer, mode: &'static str) -> ScanMeta {
    use chrono::Utc;
    ScanMeta {
        target: target.to_string(),
        noizz_version: "0.2.0",
        timestamp: Utc::now().to_rfc3339(),
        duration_secs: timer.elapsed_secs() as u64,
        flow,
        mode,
    }
}

#[derive(Serialize)]
pub struct QuickOutput {
    #[serde(flatten)]
    pub meta: ScanMeta,
    pub open_ports: Vec<PortInfo>,
    pub host_up: bool,
}

pub fn print_quick(target: &str, ports: &[PortInfo], timer: &ScanTimer, mode: &'static str) {
    let output = QuickOutput {
        meta: make_meta(target, "quick", timer, mode),
        open_ports: ports.to_vec(),
        host_up: true,
    };
    println!("{}", serde_json::to_string_pretty(&output).unwrap());
}

#[derive(Serialize)]
pub struct FetchOutput {
    #[serde(flatten)]
    pub meta: ScanMeta,
    pub services: Vec<ServiceInfo>,
    pub findings: Vec<RiskFinding>,
    pub suggestions: Vec<Suggestion>,
    pub attack_surface: AttackSurface,
    pub recommended_flow: Vec<FlowStep>,
    pub risk_level: RiskLevel,
    pub summary: String,
}

pub fn print_fetch(
    target: &str,
    services: &[ServiceInfo],
    findings: &[RiskFinding],
    suggestions: &[Suggestion],
    attack_surface: &AttackSurface,
    flow: &[FlowStep],
    risk_level: &RiskLevel,
    summary: &str,
    timer: &ScanTimer,
    mode: &'static str,
) {
    let output = FetchOutput {
        meta: make_meta(target, "fetch", timer, mode),
        services: services.to_vec(),
        findings: findings.to_vec(),
        suggestions: suggestions.to_vec(),
        attack_surface: attack_surface.clone(),
        recommended_flow: flow.to_vec(),
        risk_level: risk_level.clone(),
        summary: summary.to_string(),
    };
    println!("{}", serde_json::to_string_pretty(&output).unwrap());
}

#[derive(Serialize)]
pub struct WebOutput {
    #[serde(flatten)]
    pub meta: ScanMeta,
    pub url: String,
    pub title: Option<String>,
    pub server: Option<String>,
    pub cloud_provider: Option<String>,
    pub technologies: Vec<String>,
    pub ssl_tls_versions: Vec<String>,
    pub ssl_weak_ciphers: bool,
    pub security_headers: Vec<crate::parsers::web::SecurityHeader>,
    pub interesting_paths: Vec<String>,
    pub findings: Vec<(String, String)>,
    pub suggestions: Vec<Suggestion>,
    pub risk_level: RiskLevel,
    pub summary: String,
}

pub fn print_web(
    target: &str,
    url: &str,
    info: &WebInfo,
    findings: &[(String, crate::rules::risks::RiskSeverity)],
    suggestions: &[Suggestion],
    risk_level: &RiskLevel,
    summary: &str,
    timer: &ScanTimer,
    mode: &'static str,
) {
    let output = WebOutput {
        meta: make_meta(target, "web", timer, mode),
        url: url.to_string(),
        title: info.title.clone(),
        server: info.server.clone(),
        cloud_provider: info.cloud_provider.clone(),
        technologies: info.technologies.clone(),
        ssl_tls_versions: info.ssl_tls_versions.clone(),
        ssl_weak_ciphers: info.ssl_weak_ciphers,
        security_headers: info.security_headers.clone(),
        interesting_paths: info.interesting_paths.clone(),
        findings: findings.iter().map(|(m, s)| {
            (m.clone(), format!("{:?}", s))
        }).collect(),
        suggestions: suggestions.to_vec(),
        risk_level: risk_level.clone(),
        summary: summary.to_string(),
    };
    println!("{}", serde_json::to_string_pretty(&output).unwrap());
}

#[derive(Serialize)]
pub struct WebDeepOutput {
    #[serde(flatten)]
    pub meta: ScanMeta,
    pub url: String,
    pub technologies: Vec<String>,
    pub services: Vec<DeepServiceInfo>,
    pub nikto_findings: Vec<VulnFinding>,
    pub nuclei_findings: Vec<VulnFinding>,
    pub gobuster_paths: Vec<String>,
    pub interesting_paths: Vec<String>,
}

pub fn print_web_deep(
    target: &str,
    url: &str,
    info: &WebInfo,
    services: &[DeepServiceInfo],
    nikto_findings: &[VulnFinding],
    nuclei_findings: &[VulnFinding],
    gobuster_paths: &[String],
    timer: &ScanTimer,
    mode: &'static str,
) {
    let output = WebDeepOutput {
        meta: make_meta(target, "web-deep", timer, mode),
        url: url.to_string(),
        technologies: info.technologies.clone(),
        services: services.to_vec(),
        nikto_findings: nikto_findings.to_vec(),
        nuclei_findings: nuclei_findings.to_vec(),
        gobuster_paths: gobuster_paths.to_vec(),
        interesting_paths: info.interesting_paths.clone(),
    };
    println!("{}", serde_json::to_string_pretty(&output).unwrap());
}

#[derive(Serialize)]
pub struct DeepOutput {
    #[serde(flatten)]
    pub meta: ScanMeta,
    pub services: Vec<DeepServiceInfo>,
    pub os_detection: OsInfo,
    pub vuln_findings: Vec<VulnFinding>,
    pub traceroute: Vec<String>,
    pub risk_level: RiskLevel,
}

pub fn print_deep(
    target: &str,
    services: &[DeepServiceInfo],
    os_info: &OsInfo,
    vuln_findings: &[VulnFinding],
    traceroute: &[String],
    risk_level: &RiskLevel,
    timer: &ScanTimer,
    mode: &'static str,
) {
    let output = DeepOutput {
        meta: make_meta(target, "deep", timer, mode),
        services: services.to_vec(),
        os_detection: OsInfo::clone(os_info),
        vuln_findings: vuln_findings.to_vec(),
        traceroute: traceroute.to_vec(),
        risk_level: risk_level.clone(),
    };
    println!("{}", serde_json::to_string_pretty(&output).unwrap());
}
