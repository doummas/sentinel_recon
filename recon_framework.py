from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path
from typing import Any

import yaml
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from modules.fingerprint import FingerprintModule
from modules.models import TargetResult
from modules.port_scanner import PortScannerModule
from modules.rate_limiter import AsyncRateLimiter, HeaderRotator
from modules.reporter import ReporterModule
from modules.source_archiver import SourceArchiverModule
from modules.subdomains import SubdomainModule
from modules.url_mapper import UrlMapperModule

console = Console()


def load_config(config_path: Path) -> dict[str, Any]:
    if not config_path.exists():
        return {}
    with config_path.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
        return data if isinstance(data, dict) else {}


def parse_headers(raw_headers: list[str] | None) -> dict[str, str]:
    parsed: dict[str, str] = {}
    if not raw_headers:
        return parsed
    for item in raw_headers:
        if ":" in item:
            key, val = item.split(":", 1)
            parsed[key.strip()] = val.strip()
    return parsed


def load_domains(domain: str | None, domain_list: Path | None) -> list[str]:
    domains: list[str] = []
    if domain:
        domains.append(domain.strip().lower())
    if domain_list:
        if not domain_list.exists():
            console.print(f"[bold red]Domain file not found:[/bold red] {domain_list}")
            sys.exit(1)
        for line in domain_list.read_text(encoding="utf-8").splitlines():
            clean = line.strip().lower()
            if clean and not clean.startswith("#"):
                domains.append(clean)
    deduped: list[str] = []
    for d in domains:
        if d not in deduped:
            deduped.append(d)
    return deduped


def build_parser(config: dict[str, Any]) -> argparse.ArgumentParser:
    gen = config.get("general", {})
    default_mode = gen.get("default_mode", "passive")
    default_threads = int(gen.get("default_threads", 25))
    default_rate = float(gen.get("default_rate_limit", 10.0))
    default_timeout = int(gen.get("request_timeout", 12))
    default_out = str(gen.get("output_dir", "output"))

    parser = argparse.ArgumentParser(
        description="Modular Asynchronous Reconnaissance & OSINT Framework"
    )
    parser.add_argument("-d", "--domain", help="Single root domain (e.g., example.com)")
    parser.add_argument("-l", "--list", dest="domain_list", type=Path, help="File with target domains")
    parser.add_argument(
        "--mode",
        choices=["passive", "hybrid"],
        default=default_mode,
        help="Execution mode: passive (default) or hybrid",
    )
    parser.add_argument(
        "--confirm-scope",
        action="store_true",
        help="Required confirmation flag when running in hybrid mode",
    )
    parser.add_argument("--threads", type=int, default=default_threads, help="Worker concurrency limit")
    parser.add_argument("--rate-limit", type=float, default=default_rate, help="Requests/queries per second")
    parser.add_argument("--proxy", help="Optional HTTP/SOCKS proxy URL")
    parser.add_argument("--header", action="append", help="Custom header in 'Name: Value' format")
    parser.add_argument("--depth", type=int, help="Override crawler depth limit")
    parser.add_argument("--config", type=Path, default=Path("config.yaml"), help="Path to config.yaml")
    parser.add_argument("--output", type=Path, default=Path(default_out), help="Output root directory")
    parser.add_argument("--timeout", type=int, default=default_timeout, help="Network timeout in seconds")
    return parser


async def process_domain(
    domain: str,
    mode: str,
    config: dict[str, Any],
    rate_limiter: AsyncRateLimiter,
    header_rotator: HeaderRotator,
    args: argparse.Namespace,
) -> TargetResult:
    result = TargetResult(domain=domain, mode=mode)

    sub_mod = SubdomainModule(
        config=config,
        rate_limiter=rate_limiter,
        header_rotator=header_rotator,
        proxy=args.proxy,
        timeout=args.timeout,
    )
    await sub_mod.run(result, concurrency=args.threads)

    if mode == "hybrid":
        port_mod = PortScannerModule(
            config=config,
            rate_limiter=rate_limiter,
            timeout=float(min(args.timeout, 5)),
        )
        await port_mod.run(result, concurrency=args.threads)

    url_mod = UrlMapperModule(
        config=config,
        rate_limiter=rate_limiter,
        header_rotator=header_rotator,
        proxy=args.proxy,
        timeout=args.timeout,
    )
    await url_mod.run(result, concurrency=args.threads)

    fp_mod = FingerprintModule(
        rate_limiter=rate_limiter,
        header_rotator=header_rotator,
        proxy=args.proxy,
        timeout=float(args.timeout),
    )
    await fp_mod.run(result, concurrency=args.threads)

    archiver_mod = SourceArchiverModule(
        output_root=args.output,
        rate_limiter=rate_limiter,
        header_rotator=header_rotator,
        proxy=args.proxy,
        timeout=args.timeout,
    )
    await archiver_mod.run(result, concurrency=args.threads)

    reporter = ReporterModule(output_root=args.output)
    reporter.write_reports(result)
    return result


def render_summary(results: list[TargetResult]) -> None:
    table = Table(title="Reconnaissance Summary")
    table.add_column("Domain", style="cyan")
    table.add_column("Mode", style="magenta")
    table.add_column("Subdomains", justify="right")
    table.add_column("Live Hosts", justify="right")
    table.add_column("Open Ports", justify="right")
    table.add_column("Endpoints", justify="right")
    table.add_column("Artifacts", justify="right")

    for r in results:
        table.add_row(
            r.domain,
            r.mode,
            str(len(r.passive_subdomains)),
            str(len(r.live_hosts)),
            str(len(r.open_ports)),
            str(len(r.endpoints)),
            str(len(r.static_artifacts)),
        )
    console.print(table)


async def main_async(args: argparse.Namespace, config: dict[str, Any]) -> None:
    domains = load_domains(args.domain, args.domain_list)
    if not domains:
        console.print("[bold red]Specify -d <domain> or -l <domains.txt>[/bold red]")
        sys.exit(1)

    if args.mode == "hybrid" and not args.confirm_scope:
        console.print(
            "[bold red]Hybrid mode requires explicit authorization: pass --confirm-scope.[/bold red]"
        )
        sys.exit(1)

    if args.depth is not None:
        config.setdefault("crawler", {})["max_depth"] = max(0, args.depth)

    user_agents = config.get("general", {}).get("user_agents")
    header_rotator = HeaderRotator(
        user_agents=user_agents,
        custom_headers=parse_headers(args.header),
    )
    rate_limiter = AsyncRateLimiter(rate_per_second=args.rate_limit)

    console.print(
        Panel.fit(
            f"Mode: [bold]{args.mode}[/bold] | Targets: [bold]{len(domains)}[/bold] | "
            f"Threads: [bold]{args.threads}[/bold] | Rate: [bold]{args.rate_limit}/s[/bold]",
            title="SentinelRecon CLI",
        )
    )

    all_results: list[TargetResult] = []
    for dom in domains:
        res = await process_domain(dom, args.mode, config, rate_limiter, header_rotator, args)
        all_results.append(res)

    render_summary(all_results)


def main() -> None:
    prelim = argparse.ArgumentParser(add_help=False)
    prelim.add_argument("--config", type=Path, default=Path("config.yaml"))
    known, _ = prelim.parse_known_args()
    cfg = load_config(known.config)

    parser = build_parser(cfg)
    args = parser.parse_args()
    asyncio.run(main_async(args, cfg))


if __name__ == "__main__":
    main()
