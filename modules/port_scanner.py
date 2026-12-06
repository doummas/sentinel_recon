from __future__ import annotations

import asyncio
import ssl
from typing import Any

from modules.models import PortFinding, TargetResult
from modules.rate_limiter import AsyncRateLimiter


class PortScannerModule:
    """Asynchronous TCP connect scanner with banner grab and TLS metadata inspection."""

    DEFAULT_PORTS = [80, 443, 8080, 8443, 8000, 3000, 22, 21]

    def __init__(
        self,
        config: dict[str, Any],
        rate_limiter: AsyncRateLimiter,
        timeout: float = 4.0,
    ) -> None:
        configured_ports = config.get("ports", {}).get("targets", self.DEFAULT_PORTS)
        self.ports = [int(p) for p in configured_ports if 1 <= int(p) <= 65535]
        self.rate_limiter = rate_limiter
        self.timeout = timeout

    def _format_cert_name(self, cert_field: Any) -> str:
        if not isinstance(cert_field, tuple):
            return ""
        parts: list[str] = []
        for rdn in cert_field:
            for attr, val in rdn:
                parts.append(f"{attr}={val}")
        return ", ".join(parts)

    async def _probe_port(self, host: str, port: int) -> PortFinding | None:
        await self.rate_limiter.acquire()
        tls_ctx = ssl.create_default_context()
        tls_ctx.check_hostname = False
        tls_ctx.verify_mode = ssl.CERT_NONE

        try:
            use_tls = port in (443, 8443)
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    host,
                    port,
                    ssl=tls_ctx if use_tls else None,
                    server_hostname=host if use_tls else None,
                ),
                timeout=self.timeout,
            )
        except Exception:
            return None

        banner = ""
        tls_subject = ""
        tls_issuer = ""

        try:
            ssl_obj = writer.get_extra_info("ssl_object")
            if ssl_obj is not None:
                cert = ssl_obj.getpeercert() or {}
                tls_subject = self._format_cert_name(cert.get("subject"))
                tls_issuer = self._format_cert_name(cert.get("issuer"))

            if port in (80, 8080, 8000, 3000):
                writer.write(f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
                await writer.drain()

            data = await asyncio.wait_for(reader.read(256), timeout=1.5)
            banner = data.decode("utf-8", errors="ignore").strip().splitlines()[0] if data else ""
        except Exception:
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

        return PortFinding(
            host=host,
            port=port,
            open=True,
            banner=banner[:160],
            tls_subject=tls_subject[:160],
            tls_issuer=tls_issuer[:160],
        )

    async def run(self, result: TargetResult, concurrency: int = 25) -> None:
        if result.mode != "hybrid":
            return

        hosts = result.live_hosts or [result.domain]
        sem = asyncio.Semaphore(concurrency)
        findings: list[PortFinding] = []

        async def _worker(h: str, p: int) -> None:
            async with sem:
                item = await self._probe_port(h, p)
                if item:
                    findings.append(item)

        tasks = [_worker(h, p) for h in hosts for p in self.ports]
        await asyncio.gather(*tasks, return_exceptions=True)
        findings.sort(key=lambda x: (x.host, x.port))
        result.open_ports = findings
