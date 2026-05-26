# Noizz — Checkpoint

> Resume from here when reopening.

## State

**Status:** `completed` — v0.2.0 with JSON output, stealth/fast modes, confidence-based suggestions

**Last Step:** v0.2.0 — `--json`, `--mode stealth|normal|fast`, enhanced suggestions with confidence levels

**Next Step:** Push to GitHub, publish v0.2.0 release

---

## Progress Log

| # | Date | Step | Status |
|---|------|------|--------|
| 1 | 2026-05-26 | `cargo init`, directory structure, deps | ✅ |
| 2 | 2026-05-26 | CLI parser, process runner, tool detector | ✅ |
| 3 | 2026-05-26 | Quick flow w/ nmap fallback | ✅ |
| 4 | 2026-05-26 | Terminal reporter — colored human-readable output | ✅ |
| 5 | 2026-05-26 | `cargo build --release` — 901 KB binary | ✅ |
| 6 | 2026-05-26 | `nz.bat` alias created in `target/release/` | ✅ |
| 7 | 2026-05-26 | Live status updates during scans | ✅ |
| 8 | 2026-05-26 | **Fetch flow** — `nmap -sV -sC` → service parse → risk map → report | ✅ |
| 9 | 2026-05-26 | Static risk rules (OpenSSH outdated, Apache CVEs, vsftpd backdoor) | ✅ |
| 10 | 2026-05-26 | Suggested next steps w/ real target URLs | ✅ |
| 11 | 2026-05-26 | Service version cleanup — stripped parenthetical OS info | ✅ |
| 12 | 2026-05-26 | **Web flow** — 11 NSE scripts (http-methods, http-devframework, http-generator, http-security-headers, http-config-backup, http-errors, http-favicon, http-php-version) | ✅ |
| 13 | 2026-05-26 | Built-in tech detection (30+ header patterns, 0 deps) | ✅ |
| 14 | 2026-05-26 | Dangerous HTTP methods, backup files, error page leak detection | ✅ |
| 15 | 2026-05-26 | **GitHub Release v0.1.0** — enhanced web binary published (1 MB) | ✅ |
| 16 | 2026-05-26 | `--json` output mode (reports/json.rs) — compact machine-readable scan results | ✅ |
| 17 | 2026-05-26 | `--mode stealth|normal|fast` — nmap timing controls per flow | ✅ |
| 18 | 2026-05-26 | Enhanced suggestions with confidence levels (low/medium/high) in terminal + JSON | ✅ |
| 19 | 2026-05-26 | serde Serialize on all data types, chrono timestamps, progress to stderr | ✅ |
| 20 | 2026-05-26 | Install scripts updated to latest release URL | ✅ |

---

## Current Project Structure

```
src/
├─ cli/
│  ├─ args.rs       ← clap CLI parser — --json, --mode stealth|normal|fast
│  └─ mod.rs
├─ config.rs         ← ScanConfig — bundles mode, JSON flag, nmap timing helpers
├─ flows/
│  ├─ quick.rs      ← nmap -F → parse → report (3s)
│  ├─ fetch.rs      ← -sV -sC → service parse → adaptive NSE → risk → report
│  ├─ web.rs        ← 11 NSE scripts + whatweb + http-enum → tech detection → report
│  ├─ web_deep.rs   ← nmap + whatweb + gobuster + nikto + nuclei (6 phases)
│  ├─ deep.rs       ← -p- + -A + --script vuln,exploit → OS + traceroute + vulns
│  └─ mod.rs
├─ scanners/
│  ├─ nmap.rs       ← build_web_scripts() + build_adaptive_scripts()
│  └─ mod.rs
├─ parsers/
│  ├─ ports.rs      ← parse_ports() — "22/tcp open ssh"
│  ├─ services.rs   ← parse_services() — version extraction + cleanup
│  ├─ web.rs        ← WebInfo, parse_headers, parse_ssl, parse_advanced_nse, tech detection
│  ├─ os.rs         ← parse_deep_ports, parse_os_detection, parse_traceroute
│  ├─ vulns.rs      ← parse_vuln_scripts, parse_nikto_output, parse_nuclei_output
│  └─ mod.rs
├─ reports/
│  ├─ json.rs       ← print_quick/fetch/web/web_deep/deep() — compact JSON output
│  ├─ terminal.rs   ← print_quick/fetch/web/web_deep/deep_report() — colored terminal
│  └─ mod.rs
├─ rules/
│  ├─ risks.rs      ← evaluate_services(), Suggestion + Confidence types, suggest_next_steps()
│  └─ mod.rs
├─ utils/
│  ├─ detect.rs     ← check_tool(name) → bool
│  ├─ process.rs    ← run_command(cmd, args, timeout)
│  ├─ progress.rs   ← phase() → eprintln + ScanTimer
│  ├─ target.rs     ← normalize() → {hostname, port}
│  └─ mod.rs
└─ main.rs          ← CLI → flow routing → ScanConfig dispatch
```

---

## Verified Commands

```bash
cargo run -- scanme.nmap.org quick
```

```
🔧  Running port scan...
🔍  Parsing results...

🟢 Host: scanme.nmap.org
🟢 Host is UP

🔓 Open Ports:
  - 22/tcp → SSH
  - 80/tcp → HTTP
```

```bash
cargo run -- scanme.nmap.org fetch
```

```
🔧  Running port scan...
🔍  Detecting service versions...
⚠  Checking risk signatures...
📋  Generating report...

🟢 Host: scanme.nmap.org
🟢 Host is UP

🔓 Open Ports:
  - 22/tcp → OpenSSH 6.6.1p1 Ubuntu 2ubuntu2.13
  - 80/tcp → Apache httpd 2.4.7
  - 9929/tcp → Nping echo

⚠ Findings:
  🟡 Port 22: OpenSSH 6.6.1 — version appears outdated. Consider upgrading to 8.0+

🔍 Suggested Next Steps:
  • nikto -h http://scanme.nmap.org/
  • gobuster dir -u http://scanme.nmap.org/ -w /usr/share/wordlists/dirb/common.txt
  • nuclei -u http://scanme.nmap.org/
  • searchsploit openssh
```

---

## Binary

- Release: **1 MB** (`target/release/noizz.exe`)
- Alias: `nz.bat` in same folder (`@echo off\nnoizz %*`)
- Download: https://github.com/subhradeepsarkae-ai/noizz/releases/tag/v0.1.0

---

## To Resume

```powershell
# Ensure nmap is on PATH
$env:Path = [Environment]::GetEnvironmentVariable("PATH", "User")

# Build & run
cd D:\noizz
cargo run -- <target> quick
cargo run -- <target> fetch
cargo run -- <target> web
cargo run -- <target> web-deep
cargo run -- <target> deep
```

Ask me to:
- Install whatweb, gobuster, nikto, nuclei to unlock full `web-deep`
- Add `--output json` / `--output markdown`
- Add more risk rules
- Add nuclei scanner integration for `fetch` flow
- Build system-wide install script (add to PATH permanently)
