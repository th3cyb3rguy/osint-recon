OSINT reconnaissance for a single domain, passive by default: subdomain enumeration, WHOIS, IP geolocation, and JavaScript secret scanning from third-party sources. Live host probing and takeover checks connect to the target and only run with `--active`.

![OSINT RECON](osint-recon.png)

## What it does

1. **Subdomain enumeration** — [subfinder](https://github.com/projectdiscovery/subfinder) + certificate transparency logs via [crt.sh](https://crt.sh), merged and deduplicated
2. **Live host discovery** (`--active` only): [httpx](https://github.com/projectdiscovery/httpx) checks each subdomain for status code, title, detected tech, and resolved IP
3. **Subdomain takeover check** (`--active` only): [subzy](https://github.com/PentestPad/subzy) flags dangling CNAMEs and known takeover fingerprints
4. **JS secret scanning**: greps JS files listed by the Wayback Machine. Passive mode downloads the archived copies; `--active` downloads from the live target
5. **WHOIS** — registrar, registrant org, creation/expiry dates
6. **IP geolocation**: sends the discovered IPs to [ip-api.com](https://ip-api.com) in batches. Its free tier is plain HTTP, so this request is not encrypted

Everything lands in a per-domain output directory as raw files plus `summary.txt`.

## Requirements

| Tool | Purpose | Install |
|---|---|---|
| [subfinder](https://github.com/projectdiscovery/subfinder) | Subdomain enumeration | `go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest` |
| [httpx](https://github.com/projectdiscovery/httpx) | Live host probing | `go install github.com/projectdiscovery/httpx/cmd/httpx@latest` |
| [subzy](https://github.com/PentestPad/subzy) | Takeover detection | `go install github.com/PentestPad/subzy@latest` |
| [waybackurls](https://github.com/tomnomnom/waybackurls) | Wayback Machine URL pull | `go install github.com/tomnomnom/waybackurls@latest` |
| `curl` | HTTP requests | `apt install curl` |
| `jq` | JSON parsing | `apt install jq` |
| `dig` | DNS resolution | `apt install dnsutils` |
| `whois` | Domain registration lookup | `apt install whois` |

All of the above ship in **Kali Linux** by default or install in one line. [toilet](http://caca.zoy.org/wiki/toilet) is optional — the banner falls back to plain text if it's not installed.

## Installation

```bash
git clone https://github.com/th3cyb3rguy/osint-recon.git
cd osint-recon
chmod +x recon.sh
```

## Usage

```bash
./recon.sh [--active] <domain> [output_dir]
```

- `domain` — target domain to scan (required)
- `output_dir`: where to save results (optional, default `./osint-recon-output`)

```bash
./recon.sh example.com
./recon.sh example.com /home/user/recon-results
./recon.sh --active example.com   # authorized targets only
```

## Output files

| File | Contents |
|---|---|
| `summary.txt` | Run summary and status |
| `subdomains.txt` | Deduplicated subfinder + crt.sh results |
| `subfinder.txt` | Raw subfinder results |
| `whois.txt` | Raw WHOIS response |
| `ip_geolocation.txt` | IP, location, ISP, ASN |
| `js_files.txt` | JS URLs from the Wayback Machine |
| `secrets.txt` | Possible secrets with source URL |
| `live_hosts.txt` | Live hosts (`--active` only) |
| `takeover.txt` | Takeover candidates (`--active` only) |
| `subzy.log` | Raw subzy output (`--active` only) |

## Ethical use

**Passive mode** (default) makes no HTTP requests to the target. It queries third-party sources (subfinder sources, crt.sh, WHOIS, the Wayback Machine, ip-api.com). It does resolve the main domain with `dig`, and that DNS lookup can reach the target's nameservers.

**Active mode** (`--active`) connects to target hosts. Only use it on domains you own or are explicitly authorized to test.

## Roadmap

Planned for a future release: expanded DNS records (MX/TXT/NS/CAA), email security checks (SPF/DMARC/DKIM), security header analysis, TLS certificate details, robots.txt/sitemap collection, favicon hashing, and an HTML report.

## License

MIT — see [LICENSE](LICENSE).

## Author

Built by [th3cyb3rguy](https://th3cyb3rguy.com)

# AI Transparency

AI assistants were used to write & review code and helped in the documentation for this project.

<hr>

## Support the Work
Everything here is free. If it's helped you, consider supporting the work. Thank you.

[![Buy Me A Coffee](https://img.shields.io/badge/Support-BuyMeACoffee-yellow)](https://buymeacoffee.com/th3cyb3rguy)
