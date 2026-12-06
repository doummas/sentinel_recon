from __future__ import annotations

import asyncio
import json
import re
from typing import Any
from urllib.parse import urljoin, urlparse, urlunparse

import aiohttp
from bs4 import BeautifulSoup

from modules.models import EndpointFinding, TargetResult
from modules.rate_limiter import AsyncRateLimiter, HeaderRotator


class UrlMapperModule:
    """Historical OSINT endpoint collection and depth-limited active web spider."""

    DEFAULT_EXCLUDED_EXT = {
        ".jpg", ".jpeg", ".png", ".gif", ".webp", ".svg", ".ico",
        ".css", ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mp3",
        ".pdf", ".zip",
    }

    def __init__(
        self,
        config: dict[str, Any],
        rate_limiter: AsyncRateLimiter,
        header_rotator: HeaderRotator,
        proxy: str | None = None,
        timeout: int = 12,
    ) -> None:
        self.rate_limiter = rate_limiter
        self.header_rotator = header_rotator
        self.proxy = proxy
        self.timeout = aiohttp.ClientTimeout(total=timeout)
        crawler_cfg = config.get("crawler", {})
        self.max_depth = int(crawler_cfg.get("max_depth", 2))
        ext_list = crawler_cfg.get("excluded_extensions", list(self.DEFAULT_EXCLUDED_EXT))
        self.excluded_ext = {e.lower() if e.startswith(".") else f".{e.lower()}" for e in ext_list}

    def _is_in_scope(self, url: str, root_domain: str) -> bool:
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            return False
        host = (parsed.hostname or "").lower()
        return host == root_domain or host.endswith(f".{root_domain}")

    def _should_keep_url(self, url: str) -> bool:
        parsed = urlparse(url)
        path_lower = (parsed.path or "").lower()
        for ext in self.excluded_ext:
            if path_lower.endswith(ext):
                return False
        return True

    def _normalize_url(self, url: str) -> str:
        parsed = urlparse(url)
        clean = parsed._replace(fragment="")
        return urlunparse(clean)

    async def query_wayback(self, session: aiohttp.ClientSession, domain: str) -> set[str]:
        urls: set[str] = set()
        await self.rate_limiter.acquire()
        try:
            async with session.get(
                "https://web.archive.org/cdx/search/cdx",
                params={
                    "url": f"*.{domain}/*",
                    "output": "json",
                    "fl": "original",
                    "collapse": "urlkey",
                    "limit": 500,
                },
                headers=self.header_rotator.build_headers(),
                proxy=self.proxy,
                timeout=self.timeout,
            ) as resp:
                if resp.status == 200:
                    rows = json.loads(await resp.text())
                    for row in rows[1:]:
                        if row:
                            norm = self._normalize_url(str(row[0]))
                            if self._is_in_scope(norm, domain) and self._should_keep_url(norm):
                                urls.add(norm)
        except Exception:
            pass
        return urls

    async def query_commoncrawl(self, session: aiohttp.ClientSession, domain: str) -> set[str]:
        urls: set[str] = set()
        await self.rate_limiter.acquire()
        try:
            async with session.get(
                "https://index.commoncrawl.org/collinfo.json",
                headers=self.header_rotator.build_headers(),
                proxy=self.proxy,
                timeout=self.timeout,
            ) as idx_resp:
                if idx_resp.status != 200:
                    return urls
                collections = await idx_resp.json()
                if not collections:
                    return urls
                cdx_api = collections[0].get("cdx-api")
                if not cdx_api:
                    return urls

            await self.rate_limiter.acquire()
            async with session.get(
                cdx_api,
                params={"url": f"*.{domain}/*", "output": "json", "limit": 250},
                headers=self.header_rotator.build_headers(),
                proxy=self.proxy,
                timeout=self.timeout,
            ) as data_resp:
                if data_resp.status == 200:
                    text = await data_resp.text()
                    for line in text.splitlines():
                        if not line.strip():
                            continue
                        try:
                            rec = json.loads(line)
                            raw_url = str(rec.get("url", ""))
                            norm = self._normalize_url(raw_url)
                            if self._is_in_scope(norm, domain) and self._should_keep_url(norm):
                                urls.add(norm)
                        except json.JSONDecodeError:
                            continue
        except Exception:
            pass
        return urls

    async def query_otx(self, session: aiohttp.ClientSession, domain: str) -> set[str]:
        urls: set[str] = set()
        await self.rate_limiter.acquire()
        try:
            async with session.get(
                f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/url_list",
                params={"limit": 200, "page": 1},
                headers=self.header_rotator.build_headers(),
                proxy=self.proxy,
                timeout=self.timeout,
            ) as resp:
                if resp.status == 200:
                    payload = await resp.json()
                    for item in payload.get("url_list", []):
                        raw_url = str(item.get("url", ""))
                        norm = self._normalize_url(raw_url)
                        if self._is_in_scope(norm, domain) and self._should_keep_url(norm):
                            urls.add(norm)
        except Exception:
            pass
        return urls

    def _extract_links_from_html(self, base_url: str, html: str) -> set[str]:
        links: set[str] = set()
        soup = BeautifulSoup(html, "html.parser")
        for tag_name, attr in (("a", "href"), ("script", "src"), ("form", "action")):
            for tag in soup.find_all(tag_name):
                val = tag.get(attr)
                if isinstance(val, str) and val.strip():
                    joined = self._normalize_url(urljoin(base_url, val.strip()))
                    links.add(joined)
        return links

    async def _crawl_active(
        self,
        session: aiohttp.ClientSession,
        seed_hosts: list[str],
        root_domain: str,
        concurrency: int,
    ) -> list[EndpointFinding]:
        visited: set[str] = set()
        discovered: dict[str, EndpointFinding] = {}
        queue: asyncio.Queue[tuple[str, int]] = asyncio.Queue()
        sem = asyncio.Semaphore(concurrency)

        for host in seed_hosts:
            for scheme in ("https", "http"):
                seed = f"{scheme}://{host}/"
                if seed not in visited:
                    await queue.put((seed, 0))
                for special in ("robots.txt", "sitemap.xml"):
                    sp_url = f"{scheme}://{host}/{special}"
                    await queue.put((sp_url, 1))

        async def _fetch_and_parse(url: str, depth: int) -> None:
            if url in visited or depth > self.max_depth:
                return
            visited.add(url)

            async with sem:
                await self.rate_limiter.acquire()
                try:
                    async with session.get(
                        url,
                        headers=self.header_rotator.build_headers(),
                        proxy=self.proxy,
                        timeout=self.timeout,
                        allow_redirects=True,
                    ) as resp:
                        ctype = resp.headers.get("Content-Type", "")
                        discovered[url] = EndpointFinding(
                            url=url,
                            source="active-crawl",
                            depth=depth,
                            status=resp.status,
                            content_type=ctype,
                        )
                        if depth >= self.max_depth or resp.status >= 400:
                            return

                        body = await resp.text(errors="ignore")
                        if url.endswith("robots.txt"):
                            for line in body.splitlines():
                                if line.lower().startswith(("allow:", "disallow:")):
                                    parts = line.split(":", 1)
                                    if len(parts) == 2:
                                        candidate = self._normalize_url(
                                            urljoin(url, parts[1].strip())
                                        )
                                        if self._is_in_scope(candidate, root_domain) and self._should_keep_url(candidate):
                                            await queue.put((candidate, depth + 1))
                        elif "xml" in ctype.lower() or url.endswith("sitemap.xml"):
                            for loc in re.findall(r"<loc>(.*?)</loc>", body, flags=re.IGNORECASE):
                                candidate = self._normalize_url(loc.strip())
                                if self._is_in_scope(candidate, root_domain) and self._should_keep_url(candidate):
                                    await queue.put((candidate, depth + 1))
                        elif "html" in ctype.lower() or not ctype:
                            for candidate in self._extract_links_from_html(url, body):
                                if self._is_in_scope(candidate, root_domain) and self._should_keep_url(candidate):
                                    if candidate not in visited:
                                        await queue.put((candidate, depth + 1))
                except Exception:
                    return

        workers = [asyncio.create_task(self._worker(queue, _fetch_and_parse)) for _ in range(concurrency)]
        await queue.join()
        for w in workers:
            w.cancel()
        await asyncio.gather(*workers, return_exceptions=True)

        return list(discovered.values())

    async def _worker(self, queue: asyncio.Queue[tuple[str, int]], handler: Any) -> None:
        while True:
            url, depth = await queue.get()
            try:
                await handler(url, depth)
            finally:
                queue.task_done()

    async def run(self, result: TargetResult, concurrency: int = 25) -> None:
        domain = result.domain
        endpoints: dict[str, EndpointFinding] = {}

        async with aiohttp.ClientSession() as session:
            wb, cc, otx = await asyncio.gather(
                self.query_wayback(session, domain),
                self.query_commoncrawl(session, domain),
                self.query_otx(session, domain),
                return_exceptions=True,
            )
            for src_name, bucket in (("wayback", wb), ("commoncrawl", cc), ("otx", otx)):
                if isinstance(bucket, set):
                    for u in bucket:
                        endpoints[u] = EndpointFinding(url=u, source=src_name, depth=0)

            if result.mode == "hybrid":
                seed_hosts = result.live_hosts or [domain]
                active_items = await self._crawl_active(session, seed_hosts, domain, concurrency)
                for item in active_items:
                    endpoints[item.url] = item

        result.endpoints = sorted(endpoints.values(), key=lambda x: x.url)
