from __future__ import annotations

import asyncio
import json
import re
import uuid
from typing import Any

import aiodns
import aiohttp

from modules.models import DnsRecord, TargetResult
from modules.rate_limiter import AsyncRateLimiter, HeaderRotator


class SubdomainModule:
    """Passive OSINT subdomain discovery and asynchronous DNS resolution."""

    DOMAIN_RE = re.compile(r"^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")

    def __init__(
        self,
        config: dict[str, Any],
        rate_limiter: AsyncRateLimiter,
        header_rotator: HeaderRotator,
        proxy: str | None = None,
        timeout: int = 12,
    ) -> None:
        self.config = config
        self.rate_limiter = rate_limiter
        self.header_rotator = header_rotator
        self.proxy = proxy
        self.timeout = aiohttp.ClientTimeout(total=timeout)
        self.api_keys = config.get("api_keys", {})

    def _normalize_candidate(self, raw: str, root_domain: str) -> str | None:
        candidate = raw.strip().lower().lstrip("*.")
        candidate = candidate.rstrip(".")
        if not candidate or candidate == root_domain:
            return candidate if candidate == root_domain else None
        if candidate.endswith(f".{root_domain}") and self.DOMAIN_RE.match(candidate):
            return candidate
        return None

    async def _fetch_json(
        self,
        session: aiohttp.ClientSession,
        url: str,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
    ) -> Any:
        await self.rate_limiter.acquire()
        async with session.get(
            url,
            headers=self.header_rotator.build_headers(headers),
            params=params,
            proxy=self.proxy,
            timeout=self.timeout,
        ) as resp:
            if resp.status != 200:
                return None
            text = await resp.text()
            try:
                return json.loads(text)
            except json.JSONDecodeError:
                return None

    async def query_crtsh(self, session: aiohttp.ClientSession, domain: str) -> set[str]:
        found: set[str] = set()
        data = await self._fetch_json(
            session,
            "https://crt.sh/",
            params={"q": f"%.{domain}", "output": "json"},
        )
        if isinstance(data, list):
            for entry in data:
                name_val = str(entry.get("name_value", ""))
                for line in name_val.splitlines():
                    norm = self._normalize_candidate(line, domain)
                    if norm:
                        found.add(norm)
        return found

    async def query_virustotal(self, session: aiohttp.ClientSession, domain: str) -> set[str]:
        api_key = self.api_keys.get("virustotal", "").strip()
        found: set[str] = set()
        if not api_key:
            return found
        data = await self._fetch_json(
            session,
            f"https://www.virustotal.com/api/v3/domains/{domain}/subdomains",
            headers={"x-apikey": api_key},
            params={"limit": 40},
        )
        if isinstance(data, dict):
            for item in data.get("data", []):
                norm = self._normalize_candidate(str(item.get("id", "")), domain)
                if norm:
                    found.add(norm)
        return found

    async def query_securitytrails(self, session: aiohttp.ClientSession, domain: str) -> set[str]:
        api_key = self.api_keys.get("securitytrails", "").strip()
        found: set[str] = set()
        if not api_key:
            return found
        data = await self._fetch_json(
            session,
            f"https://api.securitytrails.com/v1/domain/{domain}/subdomains",
            headers={"APIKEY": api_key},
        )
        if isinstance(data, dict):
            for sub in data.get("subdomains", []):
                norm = self._normalize_candidate(f"{sub}.{domain}", domain)
                if norm:
                    found.add(norm)
        return found

    async def query_shodan(self, session: aiohttp.ClientSession, domain: str) -> set[str]:
        api_key = self.api_keys.get("shodan", "").strip()
        found: set[str] = set()
        if not api_key:
            return found
        data = await self._fetch_json(
            session,
            f"https://api.shodan.io/dns/domain/{domain}",
            params={"key": api_key},
        )
        if isinstance(data, dict):
            for sub in data.get("subdomains", []):
                norm = self._normalize_candidate(f"{sub}.{domain}", domain)
                if norm:
                    found.add(norm)
        return found

    async def _query_record(
        self, resolver: aiodns.DNSResolver, host: str, rtype: str
    ) -> list[str]:
        try:
            res = await resolver.query(host, rtype)
        except Exception:
            return []
        values: list[str] = []
        if rtype in ("A", "AAAA"):
            values = [str(r.host) for r in res if getattr(r, "host", None)]
        elif rtype == "CNAME":
            values = [str(r.cname).rstrip(".") for r in res if getattr(r, "cname", None)]
        elif rtype == "MX":
            values = [str(r.host).rstrip(".") for r in res if getattr(r, "host", None)]
        elif rtype == "TXT":
            for r in res:
                raw_text = getattr(r, "text", b"")
                if isinstance(raw_text, (bytes, bytearray)):
                    values.append(raw_text.decode("utf-8", errors="ignore"))
                else:
                    values.append(str(raw_text))
        return values

    async def _detect_wildcard_ips(
        self, resolver: aiodns.DNSResolver, domain: str
    ) -> set[str]:
        wildcard_ips: set[str] = set()
        for _ in range(2):
            probe = f"wildcard-check-{uuid.uuid4().hex[:10]}.{domain}"
            ips = await self._query_record(resolver, probe, "A")
            wildcard_ips.update(ips)
        return wildcard_ips

    async def resolve_all(
        self, candidates: set[str], domain: str, concurrency: int = 25
    ) -> tuple[dict[str, DnsRecord], list[str]]:
        loop = asyncio.get_running_loop()
        resolver = aiodns.DNSResolver(loop=loop)
        wildcard_ips = await self._detect_wildcard_ips(resolver, domain)
        records: dict[str, DnsRecord] = {}
        live_hosts: list[str] = []
        sem = asyncio.Semaphore(concurrency)

        async def _resolve_one(host: str) -> None:
            async with sem:
                await self.rate_limiter.acquire()
                a_recs, aaaa_recs, cname_recs, mx_recs, txt_recs = await asyncio.gather(
                    self._query_record(resolver, host, "A"),
                    self._query_record(resolver, host, "AAAA"),
                    self._query_record(resolver, host, "CNAME"),
                    self._query_record(resolver, host, "MX"),
                    self._query_record(resolver, host, "TXT"),
                )
                dangling = False
                if cname_recs and not a_recs and not aaaa_recs:
                    target_a = await self._query_record(resolver, cname_recs[0], "A")
                    if not target_a:
                        dangling = True

                is_wildcard = bool(a_recs) and set(a_recs).issubset(wildcard_ips) and bool(wildcard_ips)
                rec = DnsRecord(
                    subdomain=host,
                    a=a_recs,
                    aaaa=aaaa_recs,
                    cname=cname_recs,
                    mx=mx_recs,
                    txt=txt_recs,
                    wildcard_suspect=is_wildcard,
                    dangling_cname=dangling,
                )
                records[host] = rec
                if (a_recs or aaaa_recs or cname_recs) and not is_wildcard:
                    live_hosts.append(host)

        await asyncio.gather(*(_resolve_one(h) for h in sorted(candidates)))
        return records, sorted(set(live_hosts))

    async def run(self, result: TargetResult, concurrency: int = 25) -> None:
        domain = result.domain
        found: set[str] = {domain}
        async with aiohttp.ClientSession() as session:
            tasks = [
                self.query_crtsh(session, domain),
                self.query_virustotal(session, domain),
                self.query_securitytrails(session, domain),
                self.query_shodan(session, domain),
            ]
            gathered = await asyncio.gather(*tasks, return_exceptions=True)
            for item in gathered:
                if isinstance(item, set):
                    found.update(item)
                elif isinstance(item, Exception):
                    result.errors.append(f"Subdomain OSINT error: {item}")

        result.passive_subdomains = sorted(found)

        if result.mode == "hybrid":
            try:
                dns_map, live = await self.resolve_all(found, domain, concurrency=concurrency)
                result.dns_records = dns_map
                result.live_hosts = live
            except Exception as exc:
                result.errors.append(f"DNS resolution error: {exc}")
