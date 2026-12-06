from __future__ import annotations

import asyncio
import re

import httpx
from bs4 import BeautifulSoup

from modules.models import FingerprintFinding, TargetResult
from modules.rate_limiter import AsyncRateLimiter, HeaderRotator


class FingerprintModule:
    """HTTP fingerprinting for web servers, frameworks, CMS platforms, and CDN/WAF."""

    TECH_SIGNATURES: dict[str, list[str]] = {
        "React": [r"__next_data__", r"react-dom", r"data-reactroot"],
        "Vue.js": [r"__vue__", r"vue\.runtime", r"data-v-"],
        "Angular": [r"ng-version", r"angular\.min\.js"],
        "Next.js": [r"/_next/static/", r"__next"],
        "WordPress": [r"/wp-content/", r"/wp-includes/", r"wordpress"],
        "Drupal": [r"drupal\.settings", r"/sites/default/files/"],
        "Nginx": [r"nginx"],
        "Apache": [r"apache"],
        "Express": [r"express"],
        "jQuery": [r"jquery(?:\.min)?\.js"],
    }

    WAF_CDN_HEADERS: dict[str, list[str]] = {
        "Cloudflare": ["cf-ray", "cf-cache-status"],
        "Fastly": ["x-fastly-request-id", "fastly-io-info"],
        "Akamai": ["x-akamai-transformed", "akamai-grn"],
        "AWS CloudFront": ["x-amz-cf-id", "x-amz-cf-pop"],
        "Imperva / Incapsula": ["x-iinfo", "x-cdn"],
    }

    def __init__(
        self,
        rate_limiter: AsyncRateLimiter,
        header_rotator: HeaderRotator,
        proxy: str | None = None,
        timeout: float = 12.0,
    ) -> None:
        self.rate_limiter = rate_limiter
        self.header_rotator = header_rotator
        self.proxy = proxy
        self.timeout = timeout

    def _detect_tech(self, headers_text: str, body: str) -> list[str]:
        combined = f"{headers_text}\n{body}".lower()
        matched: list[str] = []
        for tech, patterns in self.TECH_SIGNATURES.items():
            for pat in patterns:
                if re.search(pat, combined, flags=re.IGNORECASE):
                    matched.append(tech)
                    break
        return matched

    def _detect_waf_cdn(self, headers: httpx.Headers, body: str) -> list[str]:
        lower_keys = {k.lower() for k in headers.keys()}
        detected: list[str] = []
        for provider, hdr_list in self.WAF_CDN_HEADERS.items():
            if any(h in lower_keys for h in hdr_list):
                detected.append(provider)
        if "cloudflare" in headers.get("server", "").lower() and "Cloudflare" not in detected:
            detected.append("Cloudflare")
        if "cf-ray" in lower_keys and "attention required" in body.lower():
            if "Cloudflare WAF" not in detected:
                detected.append("Cloudflare WAF")
        return detected

    async def _probe_url(self, client: httpx.AsyncClient, url: str) -> FingerprintFinding | None:
        await self.rate_limiter.acquire()
        try:
            resp = await client.get(
                url,
                headers=self.header_rotator.build_headers(),
                follow_redirects=True,
            )
        except Exception:
            return None

        chain = [str(r.url) for r in resp.history]
        final_url = str(resp.url)
        body = resp.text[:200000] if resp.text else ""
        headers_dump = "\n".join(f"{k}: {v}" for k, v in resp.headers.items())

        title = ""
        try:
            soup = BeautifulSoup(body, "html.parser")
            if soup.title and soup.title.string:
                title = soup.title.string.strip()[:120]
        except Exception:
            pass

        techs = self._detect_tech(headers_dump, body)
        waf_cdn = self._detect_waf_cdn(resp.headers, body)

        return FingerprintFinding(
            url=url,
            status_code=resp.status_code,
            final_url=final_url,
            redirect_chain=chain,
            server=resp.headers.get("server", ""),
            technologies=techs,
            waf_cdn=waf_cdn,
            title=title,
        )

    async def run(self, result: TargetResult, concurrency: int = 25) -> None:
        candidates: list[str] = []
        for ep in result.endpoints:
            if ep.url not in candidates:
                candidates.append(ep.url)

        if result.mode == "hybrid":
            for host in result.live_hosts:
                for scheme in ("https", "http"):
                    u = f"{scheme}://{host}/"
                    if u not in candidates:
                        candidates.insert(0, u)

        if not candidates:
            return

        sem = asyncio.Semaphore(concurrency)
        findings: list[FingerprintFinding] = []

        transport = httpx.AsyncHTTPTransport(proxy=self.proxy, verify=False)
        async with httpx.AsyncClient(transport=transport, timeout=self.timeout) as client:

            async def _worker(target_url: str) -> None:
                async with sem:
                    item = await self._probe_url(client, target_url)
                    if item:
                        findings.append(item)

            await asyncio.gather(*(_worker(u) for u in candidates[:300]), return_exceptions=True)

        result.fingerprints = findings
