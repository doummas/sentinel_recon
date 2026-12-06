from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class DnsRecord:
    subdomain: str
    a: list[str] = field(default_factory=list)
    aaaa: list[str] = field(default_factory=list)
    cname: list[str] = field(default_factory=list)
    mx: list[str] = field(default_factory=list)
    txt: list[str] = field(default_factory=list)
    wildcard_suspect: bool = False
    dangling_cname: bool = False


@dataclass
class PortFinding:
    host: str
    port: int
    open: bool
    banner: str = ""
    tls_subject: str = ""
    tls_issuer: str = ""


@dataclass
class EndpointFinding:
    url: str
    source: str
    depth: int = 0
    status: int | None = None
    content_type: str = ""


@dataclass
class FingerprintFinding:
    url: str
    status_code: int | None
    final_url: str
    redirect_chain: list[str] = field(default_factory=list)
    server: str = ""
    technologies: list[str] = field(default_factory=list)
    waf_cdn: list[str] = field(default_factory=list)
    title: str = ""


@dataclass
class StaticArtifactFinding:
    url: str
    local_path: str
    api_endpoints: list[str] = field(default_factory=list)
    html_comments: list[str] = field(default_factory=list)
    secret_patterns: list[str] = field(default_factory=list)
    external_domains: list[str] = field(default_factory=list)
    cloud_buckets: list[str] = field(default_factory=list)


@dataclass
class TargetResult:
    domain: str
    mode: str
    passive_subdomains: list[str] = field(default_factory=list)
    dns_records: dict[str, DnsRecord] = field(default_factory=dict)
    live_hosts: list[str] = field(default_factory=list)
    open_ports: list[PortFinding] = field(default_factory=list)
    endpoints: list[EndpointFinding] = field(default_factory=list)
    fingerprints: list[FingerprintFinding] = field(default_factory=list)
    static_artifacts: list[StaticArtifactFinding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "mode": self.mode,
            "passive_subdomains": self.passive_subdomains,
            "dns_records": {k: v.__dict__ for k, v in self.dns_records.items()},
            "live_hosts": self.live_hosts,
            "open_ports": [p.__dict__ for p in self.open_ports],
            "endpoints": [e.__dict__ for e in self.endpoints],
            "fingerprints": [f.__dict__ for f in self.fingerprints],
            "static_artifacts": [s.__dict__ for s in self.static_artifacts],
            "errors": self.errors,
        }
