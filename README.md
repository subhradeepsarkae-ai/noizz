# NOIZZ — Human Recon Engine

Lightweight, terminal-native reconnaissance CLI. One Rust binary (~1 MB), no bloat, no AI, no cloud.

## Install

**Linux / macOS:**
```bash
curl -fsSL https://raw.githubusercontent.com/subhradeepsarkae-ai/noizz/main/install.sh | sh
```

**Windows (PowerShell):**
```powershell
curl.exe -fsSL https://raw.githubusercontent.com/subhradeepsarkae-ai/noizz/main/install.ps1 | powershell -c -
```

Requirements: [nmap](https://nmap.org/download.html) (auto-installed by script on most systems).

Optional for `web-deep` mode: whatweb, gobuster, nikto, nuclei.

## Usage

```bash
noizz <target> <command>
```

| Command | Target | What it does | Time |
|---------|--------|-------------|------|
| `quick` | IP or website | Top 100 ports, fast awareness | ~3s |
| `fetch` | IP or website | Service versions + risk mapping | ~30s |
| `web` | Website only | Cloud, SSL, headers, tech, paths | ~60s |
| `web-deep` | Website only | All of web + gobuster + nikto + nuclei | ~3-5m |
| `deep` | IP only | All 65535 ports + OS detection + vuln scripts | ~5-10m |

## Examples

### Quick scan

```
$ noizz scanme.nmap.org quick

NOIZZ — Human Recon Engine

[>] Phase 1/2 → Port Discovery
[>] Phase 2/2 → Report Generation

QUICK SCAN
  Target: scanme.nmap.org

  Host is UP

Open Ports:
  22/tcp  →  SSH
  80/tcp  →  HTTP

Summary: 2 open port(s) detected

Scan completed in 2.1s
```

### Service fetch

```
$ noizz scanme.nmap.org fetch

NOIZZ — Human Recon Engine

[>] Phase 1/4 → Port Discovery
[>] Phase 2/4 → Service Fingerprinting
[>] Phase 3/4 → Targeted NSE Scripts
[>] Phase 4/4 → Risk Correlation & Report

FETCH MODE
  Target: scanme.nmap.org

Open Ports:
  22/tcp  →  OpenSSH 6.6.1p1 Ubuntu 2ubuntu2.13
  80/tcp  →  Apache httpd 2.4.7

Findings:
  [MEDIUM] Port 22: OpenSSH 6.6.1 — version appears outdated

Attack Surface:
  - Web services detected
  - SSH access exposed

Risk Level: [MEDIUM]

Scan completed in 13.8s
```

### Web recon

```
$ noizz opendev.website web

WEB RECON
  Target: opendev.website

Hosting / CDN:
  - Cloudflare

SSL/TLS:
  - Certificate valid
  - Protocols: TLS 1.2, TLS 1.3

Security Headers:
  - referrer-policy  [OK]
  - x-frame-options  [MISSING]

Interesting Paths:
  - /admin (403)
  - /.git (403)

Risk Level: [MEDIUM]

Scan completed in 24.1s
```

### Deep IP recon

```
$ noizz 10.10.10.5 deep

DEEP RECON
  Target: 10.10.10.5

  [!] Deep scan may take several minutes. Continue? [Y/n]:

[>] Phase 1/4 → Full port scan -p- on 10.10.10.5
[>] Phase 2/4 → Aggressive -A scan on detected ports
[>] Phase 3/4 → Vulnerability scripts (vuln,exploit)

Open Ports:
  22/tcp   →  OpenSSH 7.6
  80/tcp   →  Apache httpd 2.4.29
  445/tcp  →  SMB
  3306/tcp →  MySQL 5.7.33

OS Detection:
  - Linux 4.15.x (Ubuntu 18.04)

Vulnerabilities:
  [HIGH] Port 80 — CVE-2021-41773 Apache path traversal
  [MEDIUM] Port 445 — SMB exposed

Risk Level: [HIGH]

Scan completed in 182.5s
```

## Commands reference

| Flag | Description |
|------|-------------|
| `-V`, `--version` | Show version |
| `-h`, `--help` | Show help |

## FAQ

**Why Rust?** Single binary, no dependencies, ~1 MB footprint, fast execution.

**Why nmap?** Nmap is the gold standard for port scanning. Noizz orchestrates it intelligently instead of reimplementing port scanning from scratch.

**Does Noizz send data anywhere?** No. All scanning is local. No cloud, no telemetry, no AI.

## License

MIT
