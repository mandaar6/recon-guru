# reconGuru — Modular Automated Recon Framework

> **⚠️ For authorized security testing only. Read [DISCLAIMER.md](DISCLAIMER.md) before use.**

reconGuru is a modular, automated reconnaissance framework for Linux, designed for bug bounty hunters and penetration testers. It chains multiple OSINT sources and active scanning tools into a fully automated pipeline, producing structured JSON output and a professional dark-themed HTML report.

---

## 🔥 Features

| Feature | Details |
|---|---|
| **Subdomain Enumeration** | 8 OSINT sources + DNS bruteforce (10k wordlist) |
| **Live Detection** | Async HTTP/HTTPS probing with status bucketing |
| **Tech Fingerprinting** | whatweb, wappalyzer, response header analysis |
| **Port Scanning** | masscan (fast) + nmap (versioned) full 0-65535 |
| **CVE & Exploit Lookup** | searchsploit (ExploitDB) + NVD NIST API |
| **Shodan Enrichment** | Banners, vuln cross-reference, geolocation |
| **Screenshots** | gowitness for visual confirmation |
| **HTML Report** | Self-contained dark-theme report, no CDN |
| **Stealth Mode** | Random jitter, capped concurrency |
| **Config-driven** | All behavior via `config/config.yaml` |

---

## 🚀 Installation

### Native (pip install)

```bash
git clone https://github.com/you/reconguru.git
cd reconguru
pip install -e .
reconGuru --help
```

**System requirements (must be installed separately):**
```bash
# Kali Linux / Debian / Ubuntu
sudo apt install masscan nmap whatweb exploitdb

# gowitness
go install github.com/sensepost/gowitness@latest
```

### Docker

```bash
git clone https://github.com/you/reconguru.git
cd reconguru

# Build image
docker compose build

# Run full scan
docker compose run reconguru full example.com

# Run with custom config
docker compose run -v ./my-config.yaml:/app/config/config.yaml reconguru full example.com
```

Results appear in `./outputs/` on your host machine.

---

## 📋 Usage

### Subcommands

```bash
# Full pipeline (stages 1-8)
reconGuru full example.com

# Stage 1 only — subdomain enumeration
reconGuru subdomains example.com

# Stage 2 only — live probing
reconGuru probe example.com

# Stage 3 only — tech stack fingerprinting
reconGuru tech example.com

# Stages 4+5 — port scanning + CVE lookup
reconGuru portscan example.com

# Stage 6 — Shodan enrichment
reconGuru enrich example.com

# Regenerate HTML report from existing JSON output
reconGuru report example.com
```

### Global Flags

| Flag | Description |
|---|---|
| `--config, -c` | Path to config.yaml (default: `./config/config.yaml`) |
| `--output-dir, -o` | Override output directory |
| `--input-file, -i` | Text file with one domain/subdomain per line |
| `--stealth` | Enable stealth mode (100-500ms jitter, concurrency ≤ 10) |
| `--no-confirm` | Skip authorization confirmation prompt |
| `--format` | Output format: `json`, `html`, or `both` (default: `both`) |

### Examples

```bash
# Scan with stealth mode and custom output dir
reconGuru full example.com --stealth --output-dir /tmp/recon

# Use a file of subdomains for tech fingerprinting
reconGuru tech example.com --input-file subdomains.txt

# Skip authorization prompt (for automation)
reconGuru full example.com --no-confirm

# Port scan only, JSON output
reconGuru portscan example.com --format json

# Docker with stealth
docker compose run reconguru full example.com --stealth
```

---

## ⚙️ Configuration Reference

Configuration lives in `config/config.yaml`. All behavior is controlled here — nothing is hardcoded.

### API Keys

```yaml
api_keys:
  shodan: ""           # Shodan API key (enables Stage 6)
  securitytrails: ""   # SecurityTrails API key
  urlscan: ""          # URLScan API key
  virustotal: ""       # VirusTotal API key
  censys_id: ""        # Censys API ID
  censys_secret: ""    # Censys API Secret
```

**Note:** Sources with `requires_api_key: true` automatically disable themselves at startup if the key is empty, with a warning: `[~] <source> disabled — no API key configured`

### Subdomain Sources

Each source can be toggled with `enabled: true/false`:

| Source | Free? | Notes |
|---|---|---|
| `crtsh` | ✅ Free | Certificate Transparency logs |
| `hackertarget` | ✅ Free | HackerTarget DNS search |
| `alienvault_otx` | ✅ Free | AlienVault passive DNS |
| `urlscan` | ⚠️ API Key | URLScan.io (key required) |
| `securitytrails` | ⚠️ API Key | SecurityTrails (key required) |
| `virustotal` | ⚠️ API Key | VirusTotal (key required) |
| `wayback_machine` | ✅ Free | Wayback Machine CDX API |
| `dns_bruteforce` | ✅ Free | Local DNS resolution wordlist |

### Port Scanning

```yaml
port_scanning:
  masscan:
    enabled: true
    ports: "0-65535"
    rate: 1000        # packets per second
  nmap:
    enabled: true
    flags: "-sV -sC --open"
```

### Behavior

```yaml
behaviour:
  stealth_mode: false
  rate_limit_ms: 200             # ms between requests
  timeout_seconds: 10
  max_concurrent_requests: 50   # reduced to 10 in stealth mode
  confirm_before_scan: true     # authorization prompt
  user_agent: "reconGuru/1.0"
```

---

## 📁 Output Structure

All output goes to: `./outputs/<domain>/<YYYY-MM-DD_HH-MM-SS>/`

```
outputs/
└── example.com/
    └── 2025-01-15_14-32-00/
        ├── subdomains.txt              # Raw deduplicated list
        ├── subdomains_by_source.json   # Source attribution
        ├── live_subdomains.json        # Probing results
        ├── analysis/
        │   ├── tech_stack.json         # Technologies & headers
        │   ├── ports_services.json     # Ports, services, CVEs
        │   ├── exploits_cves.json      # CVE/exploit details
        │   └── shodan.json             # Shodan enrichment
        ├── screenshots/                # PNG screenshots
        ├── report.html                 # Self-contained HTML report
        └── run.log                     # Full timestamped log
```

---

## ⚖️ Legal

See [DISCLAIMER.md](DISCLAIMER.md) for the full legal disclaimer. By using reconGuru you agree to only test systems you own or have **explicit written authorization** to test.
