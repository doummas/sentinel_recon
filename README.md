# SentinelRecon

**SentinelRecon** is a modular, asynchronous Python reconnaissance and OSINT framework for authorized security research. It combines passive intelligence sources with optional active discovery to help map a domain's externally visible attack surface and produce structured reports.

> **Use responsibly:** Only assess domains and systems you own or have explicit permission to test. Follow each data provider's terms, applicable laws, and the target organization's scope and rate limits.

## Features

### Passive intelligence collection
- Discovers subdomains through Certificate Transparency (`crt.sh`) and optional VirusTotal, SecurityTrails, and Shodan API integrations.
- Collects historical URLs from the Wayback Machine, Common Crawl, and AlienVault OTX.
- Filters discovered subdomains and URLs to the supplied root domain.

### Optional active discovery
- Resolves A, AAAA, CNAME, MX, and TXT DNS records.
- Flags possible wildcard DNS results and possible dangling CNAME records.
- Checks a configurable list of TCP ports and records limited service-banner and TLS certificate metadata.
- Crawls in-scope web pages with a configurable depth limit, including links found in HTML, `robots.txt`, and sitemaps.

### Web analysis and artifacts
- Fingerprints web technologies using response headers and page content.
- Identifies selected CDN/WAF indicators from response headers.
- Archives eligible HTML and JavaScript responses locally.
- Searches archived content for API/path patterns, HTML comments, selected secret formats, external domains, and cloud-storage references.

### Reporting
- Writes a structured `recon_dataset.json` file.
- Generates a human-readable `report.md`.
- Displays a terminal summary of discovered subdomains, live hosts, ports, endpoints, and artifacts.

## Project structure

```text
sentinel_recon/
├── config.yaml
├── requirements.txt
├── recon_framework.py
└── modules/
    ├── fingerprint.py
    ├── models.py
    ├── port_scanner.py
    ├── rate_limiter.py
    ├── reporter.py
    ├── source_archiver.py
    ├── subdomains.py
    └── url_mapper.py
```

## Requirements

- Python 3.10 or newer
- Internet access to reach the selected public intelligence sources and authorized target
- Optional API credentials for VirusTotal, SecurityTrails, and Shodan

## Installation

Clone the repository and enter its directory:

```bash
git clone <YOUR_REPOSITORY_URL>
cd sentinel_recon
```

Create and activate a virtual environment:

```bash
python -m venv .venv
```

Linux/macOS:

```bash
source .venv/bin/activate
```

Windows PowerShell:

```powershell
.venv\Scripts\Activate.ps1
```

Install dependencies:

```bash
python -m pip install -r requirements.txt
```

## Configuration

Edit `config.yaml` to adjust defaults:

- `general.default_mode`: defaults to `passive`.
- `general.default_threads`: worker concurrency setting.
- `general.default_rate_limit`: shared request/query rate limit.
- `general.request_timeout`: network timeout in seconds.
- `general.output_dir`: report and artifact output directory.
- `api_keys`: optional VirusTotal, SecurityTrails, and Shodan credentials.
- `ports.targets`: TCP ports checked in hybrid mode.
- `crawler.max_depth`: active crawler depth.
- `crawler.excluded_extensions`: file extensions excluded from URL collection.

Keep API credentials private. Do not commit real keys to Git. Use a local configuration file or another secrets-management method, and rotate any credential that has been exposed.

## Usage

Run a single domain in the default passive mode:

```bash
python recon_framework.py --domain example.org
```

Run a list of domains:

```bash
python recon_framework.py --list domains.txt
```

Run hybrid mode **only when you have explicit authorization**:

```bash
python recon_framework.py --domain example.org --mode hybrid --confirm-scope
```

The `--confirm-scope` flag is a deliberate acknowledgement required by the CLI; it does not independently verify authorization or enforce a written scope policy. The operator is responsible for ensuring every target is approved.

Useful options:

```text
-d, --domain         Single root domain
-l, --list           File containing target domains (one per line)
--mode               passive or hybrid
--confirm-scope      Required acknowledgement for hybrid mode
--threads            Worker concurrency limit
--rate-limit         Shared request/query rate limit per second
--proxy              Optional HTTP/SOCKS proxy URL where supported
--header             Custom request header; may be repeated
--depth              Override active crawler depth
--config             Configuration file path
--output             Output root directory
--timeout            Network timeout in seconds
```

Example with custom output and conservative settings:

```bash
python recon_framework.py \
  --domain example.org \
  --mode passive \
  --rate-limit 2 \
  --threads 5 \
  --output ./results
```

## Modes and network activity

| Capability | Passive mode | Hybrid mode |
|---|---:|---:|
| Passive subdomain sources | Yes | Yes |
| Historical URL sources | Yes | Yes |
| DNS record resolution | No | Yes |
| TCP port checks | No | Yes |
| Active in-scope web crawl | No | Yes |
| HTTP fingerprinting of collected URLs | Yes | Yes |
| HTML/JavaScript retrieval and archiving | Yes, for eligible collected URLs | Yes |

**Important:** “Passive” describes the subdomain and URL discovery stages, not a zero-contact mode. The fingerprinting and source-archiving modules make HTTP requests to eligible discovered URLs in both modes. Review the target scope before running either mode.

## Output

By default, results are written under `output/<domain>/`:

```text
output/
└── example.org/
    ├── recon_dataset.json
    ├── report.md
    └── ... archived HTML/JavaScript files
```

The JSON dataset contains the collected findings, including DNS records, open ports, endpoints, fingerprints, static artifact metadata, and execution errors. The Markdown report summarizes those findings.

## Important limitations

- Findings are indicators for further validation, not proof that a vulnerability exists.
- Secret detection checks for selected patterns and records which pattern types were found; it does not validate credentials or prove that a value is usable.
- Technology and WAF/CDN detection is signature-based and may produce false positives or miss technologies.
- A possible dangling CNAME or cloud-storage reference requires manual verification.
- The configured port list is finite; it is not a full TCP port-range scan.
- The crawler is depth-limited and only follows supported in-scope URLs.
- Third-party data sources may rate-limit requests, change APIs, or return incomplete results.
- TLS certificate verification is disabled in the current HTTP fingerprinting and port-inspection implementation. Treat certificate metadata as observational only; do not use these checks as a certificate-validation test.
- The tool is asynchronous, but concurrency and request rates should be kept appropriate for the authorized environment.

## Responsible use

Use SentinelRecon only for:
- Domains and infrastructure you own.
- Authorized penetration tests and security assessments.
- Bug bounty programs where the exact target is in scope.
- Controlled labs and educational environments.

Do not use it to scan third-party systems without permission. Respect program rules, rate limits, provider terms, and applicable law. Avoid collecting, retaining, or sharing sensitive data unnecessarily.

## Development notes

SentinelRecon is organized into independent modules for discovery, DNS resolution, crawling, fingerprinting, source archiving, and reporting. The command-line entry point coordinates these modules and shares configuration, rate limiting, and request-header handling.

AI tools assisted the development process. The code, generated suggestions, and findings should still be reviewed and tested by a human before use in a real assessment.

## License

No license file was included in the supplied project archive. Add a `LICENSE` file before presenting the repository as open source, and choose a license that matches how you want others to use, modify, and distribute the project.
