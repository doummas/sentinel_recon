from __future__ import annotations

import asyncio
import re
from pathlib import Path
from urllib.parse import urlparse

import aiohttp
from bs4 import BeautifulSoup, Comment

from modules.models import StaticArtifactFinding, TargetResult
from modules.rate_limiter import AsyncRateLimiter, HeaderRotator


class SourceArchiverModule:
    """Downloads HTML/JS sources into path-mirrored directories and runs static extractors."""

    API_ENDPOINT_RE = re.compile(r"""(?:["'`])(/(?:api|v[1-9]|graphql|admin|auth|internal)/[a-zA-Z0-9_./-]{1,120})(?:["'`])""")
    EXTERNAL_DOMAIN_RE = re.compile(r"""https?://([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})""")
    CLOUD_BUCKET_RE = re.compile(
        r"""(?:[a-zA-Z0-9.-]+\.s3(?:\.[a-z0-9-]+)?\.amazonaws\.com|storage\.googleapis\.com/[a-zA-Z0-9._-]+|[a-zA-Z0-9.-]+\.blob\.core\.windows\.net)""",
        flags=re.IGNORECASE,
    )
    SECRET_PATTERNS: dict[str, re.Pattern[str]] = {
        "AWS Access Key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "Google API Key": re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
        "JWT Token": re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    }

    def __init__(
        self,
        output_root: Path,
        rate_limiter: AsyncRateLimiter,
        header_rotator: HeaderRotator,
        proxy: str | None = None,
        timeout: int = 12,
    ) -> None:
        self.output_root = output_root
        self.rate_limiter = rate_limiter
        self.header_rotator = header_rotator
        self.proxy = proxy
        self.timeout = aiohttp.ClientTimeout(total=timeout)

    def _sanitize_segment(self, seg: str) -> str:
        cleaned = re.sub(r"[^a-zA-Z0-9._-]", "_", seg)
        cleaned = cleaned.strip(".")
        return cleaned or "item"

    def build_local_path(self, domain: str, url: str) -> Path:
        """Maps a URL strictly inside output_root/domain mirroring URL path structure."""
        base_dir = (self.output_root / self._sanitize_segment(domain)).resolve()
        parsed = urlparse(url)
        raw_parts = [p for p in parsed.path.split("/") if p and p not in (".", "..")]

        if not raw_parts:
            rel_file = Path("index.html")
        else:
            safe_parts = [self._sanitize_segment(p) for p in raw_parts]
            if parsed.path.endswith("/"):
                rel_file = Path(*safe_parts) / "index.html"
            else:
                rel_file = Path(*safe_parts)

        target_path = (base_dir / rel_file).resolve()
        if not str(target_path).startswith(str(base_dir)):
            target_path = base_dir / "sanitized_fallback.txt"
        return target_path

    def _parse_content(self, content: str, is_html: bool, root_domain: str) -> dict[str, list[str]]:
        api_endpoints = sorted(set(self.API_ENDPOINT_RE.findall(content)))
        html_comments: list[str] = []

        if is_html:
            soup = BeautifulSoup(content, "html.parser")
            for c in soup.find_all(string=lambda text: isinstance(text, Comment)):
                trimmed = str(c).strip()
                if trimmed:
                    html_comments.append(trimmed[:160])

        secrets_found: list[str] = []
        for label, pattern in self.SECRET_PATTERNS.items():
            if pattern.search(content):
                secrets_found.append(label)

        ext_domains: set[str] = set()
        for dom in self.EXTERNAL_DOMAIN_RE.findall(content):
            d_low = dom.lower()
            if d_low != root_domain and not d_low.endswith(f".{root_domain}"):
                ext_domains.add(d_low)

        buckets = sorted(set(self.CLOUD_BUCKET_RE.findall(content)))

        return {
            "api_endpoints": api_endpoints[:100],
            "html_comments": sorted(set(html_comments))[:100],
            "secret_patterns": sorted(set(secrets_found)),
            "external_domains": sorted(ext_domains)[:100],
            "cloud_buckets": buckets[:100],
        }

    async def _archive_one(
        self, session: aiohttp.ClientSession, url: str, domain: str
    ) -> StaticArtifactFinding | None:
        await self.rate_limiter.acquire()
        try:
            async with session.get(
                url,
                headers=self.header_rotator.build_headers(),
                proxy=self.proxy,
                timeout=self.timeout,
                allow_redirects=True,
            ) as resp:
                if resp.status >= 400:
                    return None
                ctype = resp.headers.get("Content-Type", "").lower()
                is_html = "html" in ctype or url.endswith((".html", ".htm", "/"))
                is_js = "javascript" in ctype or url.endswith(".js")
                if not (is_html or is_js):
                    return None

                text = await resp.text(errors="ignore")
                if not text:
                    return None

                local_path = self.build_local_path(domain, url)
                local_path.parent.mkdir(parents=True, exist_ok=True)
                local_path.write_text(text, encoding="utf-8", errors="ignore")

                parsed_data = self._parse_content(text, is_html=is_html, root_domain=domain)
                return StaticArtifactFinding(
                    url=url,
                    local_path=str(local_path),
                    api_endpoints=parsed_data["api_endpoints"],
                    html_comments=parsed_data["html_comments"],
                    secret_patterns=parsed_data["secret_patterns"],
                    external_domains=parsed_data["external_domains"],
                    cloud_buckets=parsed_data["cloud_buckets"],
                )
        except Exception:
            return None

    async def run(self, result: TargetResult, concurrency: int = 25) -> None:
        urls: list[str] = []
        for ep in result.endpoints:
            if ep.url.endswith((".js", ".html", ".htm", "/")) or "html" in ep.content_type.lower() or "javascript" in ep.content_type.lower():
                if ep.url not in urls:
                    urls.append(ep.url)

        if not urls and result.mode == "hybrid":
            for host in result.live_hosts:
                for scheme in ("https", "http"):
                    u = f"{scheme}://{host}/"
                    if u not in urls:
                        urls.append(u)

        if not urls:
            return

        sem = asyncio.Semaphore(concurrency)
        artifacts: list[StaticArtifactFinding] = []

        async with aiohttp.ClientSession() as session:

            async def _worker(target_url: str) -> None:
                async with sem:
                    art = await self._archive_one(session, target_url, result.domain)
                    if art:
                        artifacts.append(art)

            await asyncio.gather(*(_worker(u) for u in urls[:250]), return_exceptions=True)

        result.static_artifacts = artifacts
