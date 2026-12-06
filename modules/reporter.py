from __future__ import annotations

import json
from pathlib import Path

from modules.models import TargetResult


class ReporterModule:
    """Writes structured JSON datasets and Markdown summaries per target domain."""

    def __init__(self, output_root: Path) -> None:
        self.output_root = output_root

    def write_reports(self, result: TargetResult) -> tuple[Path, Path]:
        target_dir = self.output_root / result.domain
        target_dir.mkdir(parents=True, exist_ok=True)

        json_path = target_dir / "recon_dataset.json"
        md_path = target_dir / "report.md"

        json_path.write_text(
            json.dumps(result.to_dict(), indent=2, sort_keys=False),
            encoding="utf-8",
        )

        lines: list[str] = [
            f"# Reconnaissance Report: `{result.domain}`",
            "",
            f"- **Execution Mode:** `{result.mode}`",
            f"- **Passive Subdomains Found:** {len(result.passive_subdomains)}",
            f"- **Resolved Live Hosts:** {len(result.live_hosts)}",
            f"- **Open Ports:** {len(result.open_ports)}",
            f"- **Mapped Endpoints:** {len(result.endpoints)}",
            f"- **Fingerprinted URLs:** {len(result.fingerprints)}",
            f"- **Static Code Artifacts:** {len(result.static_artifacts)}",
            "",
            "## Passive & DNS Subdomains",
            "",
        ]

        for sub in result.passive_subdomains:
            rec = result.dns_records.get(sub)
            flags: list[str] = []
            if rec:
                if rec.a:
                    flags.append(f"A={','.join(rec.a)}")
                if rec.cname:
                    flags.append(f"CNAME={','.join(rec.cname)}")
                if rec.wildcard_suspect:
                    flags.append("WILDCARD_SUSPECT")
                if rec.dangling_cname:
                    flags.append("DANGLING_CNAME")
            suffix = f" ({' | '.join(flags)})" if flags else ""
            lines.append(f"- `{sub}`{suffix}")

        lines.extend(["", "## Open Ports & Services", ""])
        if result.open_ports:
            for pf in result.open_ports:
                info = f"banner=`{pf.banner}`" if pf.banner else ""
                tls = f"tls_subject=`{pf.tls_subject}`" if pf.tls_subject else ""
                meta = " ".join(x for x in (info, tls) if x)
                lines.append(f"- `{pf.host}:{pf.port}` {meta}".strip())
        else:
            lines.append("- None recorded (passive mode or no open target ports).")

        lines.extend(["", "## Mapped URLs & Endpoints", ""])
        for ep in result.endpoints[:100]:
            status_str = f" [{ep.status}]" if ep.status is not None else ""
            lines.append(f"- `{ep.url}` *(source: {ep.source}, depth: {ep.depth}{status_str})*")

        lines.extend(["", "## Technology Fingerprints", ""])
        for fp in result.fingerprints:
            tech_str = ", ".join(fp.technologies) if fp.technologies else "None detected"
            waf_str = ", ".join(fp.waf_cdn) if fp.waf_cdn else "None detected"
            lines.append(
                f"- `{fp.url}` -> status=`{fp.status_code}` server=`{fp.server}` "
                f"tech=[{tech_str}] waf/cdn=[{waf_str}]"
            )

        lines.extend(["", "## Static Code Artifacts", ""])
        for art in result.static_artifacts:
            lines.append(f"### `{art.url}` -> `{art.local_path}`")
            lines.append(f"- API/Path matches: {len(art.api_endpoints)}")
            lines.append(f"- HTML comments: {len(art.html_comments)}")
            lines.append(f"- Secret pattern matches: {', '.join(art.secret_patterns) if art.secret_patterns else 'None'}")
            lines.append(f"- Cloud buckets: {', '.join(art.cloud_buckets) if art.cloud_buckets else 'None'}")
            lines.append(f"- External domains: {', '.join(art.external_domains[:15]) if art.external_domains else 'None'}")
            lines.append("")

        if result.errors:
            lines.extend(["## Execution Warnings / Errors", ""])
            for err in result.errors:
                lines.append(f"- {err}")

        md_path.write_text("
".join(lines).strip() + "
", encoding="utf-8")
        return json_path, md_path
