"""Fail-closed inference allowlist with network-zone, sensitivity, and concurrency guards."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
import ipaddress
import json
from pathlib import Path
import threading
from typing import Any, Iterator, Mapping, Sequence
from urllib.parse import urlparse

VALID_TRUST_ZONES = frozenset({"local_trusted", "cloud_fallback"})
VALID_CAPABILITIES = frozenset({"distill", "chat", "embed", "rerank"})
VALID_SENSITIVITIES = frozenset({"L1", "L2", "L3"})

# Tailscale CGNAT range (RFC 6598)
_TAILSCALE_NET = ipaddress.ip_network("100.64.0.0/10")


class AllowlistError(ValueError):
    """Raised when an inference allowlist configuration or route violates policy."""


def is_local_trusted_host(hostname: str | None) -> bool:
    """Return True only if hostname is loopback, RFC1918 LAN, or Tailscale CGNAT IP.

    Fail-closed: arbitrary domain names (even internal DNS) are rejected for
    `local_trusted` to prevent DNS rebinding or accidental public routing.
    """
    if not hostname:
        return False
    host = hostname.strip().lower()
    if host == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    if ip.is_loopback or ip.is_private or ip.is_link_local:
        return True
    if isinstance(ip, ipaddress.IPv4Address) and ip in _TAILSCALE_NET:
        return True
    return False


@dataclass(frozen=True)
class EndpointConfig:
    id: str
    base_url: str
    model: str
    trust_zone: str
    priority: int
    capabilities: frozenset[str]
    max_concurrency: int = 1
    enabled: bool = True
    api_key_env: str | None = None
    notes: str = ""

    def __post_init__(self) -> None:
        if not self.id or not self.id.strip():
            raise AllowlistError("endpoint id must be non-empty")
        if self.trust_zone not in VALID_TRUST_ZONES:
            raise AllowlistError(f"invalid trust_zone for {self.id}: {self.trust_zone}")
        if not self.capabilities or not self.capabilities.issubset(VALID_CAPABILITIES):
            raise AllowlistError(f"invalid capabilities for {self.id}: {sorted(self.capabilities)}")
        if self.max_concurrency < 1:
            raise AllowlistError(f"max_concurrency must be >= 1 for {self.id}")
        parsed = urlparse(self.base_url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise AllowlistError(f"invalid base_url for {self.id}: {self.base_url}")
        if self.trust_zone == "local_trusted" and not is_local_trusted_host(parsed.hostname):
            raise AllowlistError(
                f"local_trusted endpoint {self.id} must resolve to loopback/LAN/Tailscale IP, "
                f"got hostname={parsed.hostname!r}"
            )


@dataclass(frozen=True)
class RouteDecision:
    mode: str  # "inference" | "pure_retrieval_fallback"
    endpoint: EndpointConfig | None
    reason: str
    sensitivity: str
    candidates_considered: int = 0


class InferenceAllowlist:
    """Thread-safe, fail-closed router over explicitly allowlisted inference endpoints."""

    def __init__(
        self,
        endpoints: Sequence[EndpointConfig],
        *,
        cloud_fallback_enabled: bool = False,
        hard_concurrency_caps: Mapping[str, int] | None = None,
    ) -> None:
        seen_ids: set[str] = set()
        self._endpoints: list[EndpointConfig] = []
        self._semaphores: dict[str, threading.BoundedSemaphore] = {}
        caps = dict(hard_concurrency_caps or {})

        for ep in endpoints:
            if ep.id in seen_ids:
                raise AllowlistError(f"duplicate endpoint id: {ep.id}")
            cap = caps.get(ep.id)
            if cap is not None and ep.max_concurrency > cap:
                raise AllowlistError(
                    f"endpoint {ep.id} max_concurrency={ep.max_concurrency} exceeds hard cap {cap}"
                )
            seen_ids.add(ep.id)
            self._endpoints.append(ep)
            self._semaphores[ep.id] = threading.BoundedSemaphore(ep.max_concurrency)

        self._endpoints.sort(key=lambda e: (e.priority, e.id))
        self.cloud_fallback_enabled = bool(cloud_fallback_enabled)

    @classmethod
    def from_dict(
        cls,
        data: Mapping[str, Any],
        *,
        hard_concurrency_caps: Mapping[str, int] | None = None,
    ) -> "InferenceAllowlist":
        if not isinstance(data, Mapping):
            raise AllowlistError("allowlist root must be a JSON object")
        raw_eps = data.get("endpoints")
        if not isinstance(raw_eps, list):
            raise AllowlistError("allowlist 'endpoints' must be a list")
        endpoints: list[EndpointConfig] = []
        for item in raw_eps:
            if not isinstance(item, Mapping):
                raise AllowlistError("each endpoint entry must be an object")
            caps_raw = item.get("capabilities", [])
            if not isinstance(caps_raw, list):
                raise AllowlistError(f"capabilities must be a list for {item.get('id')}")
            endpoints.append(
                EndpointConfig(
                    id=str(item.get("id", "")).strip(),
                    base_url=str(item.get("base_url", "")).strip(),
                    model=str(item.get("model", "")).strip(),
                    trust_zone=str(item.get("trust_zone", "")).strip(),
                    priority=int(item.get("priority", 100)),
                    capabilities=frozenset(str(c).strip() for c in caps_raw),
                    max_concurrency=int(item.get("max_concurrency", 1)),
                    enabled=bool(item.get("enabled", True)),
                    api_key_env=(str(item["api_key_env"]).strip() if item.get("api_key_env") else None),
                    notes=str(item.get("notes", "")),
                )
            )
        return cls(
            endpoints,
            cloud_fallback_enabled=bool(data.get("cloud_fallback_enabled", False)),
            hard_concurrency_caps=hard_concurrency_caps,
        )

    @classmethod
    def from_file(
        cls,
        path: Path | str,
        *,
        hard_concurrency_caps: Mapping[str, int] | None = None,
    ) -> "InferenceAllowlist":
        raw = json.loads(Path(path).read_text(encoding="utf-8-sig"))
        return cls.from_dict(raw, hard_concurrency_caps=hard_concurrency_caps)

    def get_endpoint(self, endpoint_id: str) -> EndpointConfig:
        for ep in self._endpoints:
            if ep.id == endpoint_id:
                return ep
        raise AllowlistError(f"endpoint not in allowlist: {endpoint_id}")

    def candidates_for(
        self,
        *,
        capability: str,
        sensitivity: str,
        allow_cloud_fallback: bool = False,
    ) -> list[EndpointConfig]:
        if capability not in VALID_CAPABILITIES:
            raise AllowlistError(f"invalid capability: {capability}")
        if sensitivity not in VALID_SENSITIVITIES:
            raise AllowlistError(f"invalid sensitivity: {sensitivity}")

        local_eps = [
            ep
            for ep in self._endpoints
            if ep.enabled
            and ep.trust_zone == "local_trusted"
            and capability in ep.capabilities
        ]

        # Hard gate: L3 personal privacy NEVER routes to cloud_fallback.
        if sensitivity == "L3":
            return local_eps

        if allow_cloud_fallback and self.cloud_fallback_enabled:
            cloud_eps = [
                ep
                for ep in self._endpoints
                if ep.enabled
                and ep.trust_zone == "cloud_fallback"
                and capability in ep.capabilities
            ]
            return local_eps + cloud_eps

        return local_eps

    def route(
        self,
        *,
        capability: str,
        sensitivity: str,
        allow_cloud_fallback: bool = False,
        healthy_ids: set[str] | None = None,
    ) -> RouteDecision:
        candidates = self.candidates_for(
            capability=capability,
            sensitivity=sensitivity,
            allow_cloud_fallback=allow_cloud_fallback,
        )
        for ep in candidates:
            if healthy_ids is None or ep.id in healthy_ids:
                return RouteDecision(
                    mode="inference",
                    endpoint=ep,
                    reason=f"selected_{ep.trust_zone}",
                    sensitivity=sensitivity,
                    candidates_considered=len(candidates),
                )
        reason = (
            "l3_locked_local_unavailable"
            if sensitivity == "L3"
            else "no_healthy_allowlisted_endpoint"
        )
        return RouteDecision(
            mode="pure_retrieval_fallback",
            endpoint=None,
            reason=reason,
            sensitivity=sensitivity,
            candidates_considered=len(candidates),
        )

    @contextmanager
    def acquire_slot(
        self,
        endpoint_id: str,
        *,
        blocking: bool = True,
        timeout: float | None = None,
    ) -> Iterator[EndpointConfig]:
        ep = self.get_endpoint(endpoint_id)
        sem = self._semaphores[endpoint_id]
        acquired = sem.acquire(blocking=blocking, timeout=timeout) if blocking and timeout is not None else sem.acquire(blocking=blocking)
        if not acquired:
            raise TimeoutError(f"concurrency slot saturated for endpoint {endpoint_id} (max={ep.max_concurrency})")
        try:
            yield ep
        finally:
            sem.release()

    def desensitized_summary(self) -> dict[str, Any]:
        """Return a strictly desensitized structural summary (no URLs, no secrets)."""
        return {
            "cloud_fallback_enabled": self.cloud_fallback_enabled,
            "total_endpoints": len(self._endpoints),
            "enabled_local_trusted": sum(
                1 for e in self._endpoints if e.enabled and e.trust_zone == "local_trusted"
            ),
            "enabled_cloud_fallback": sum(
                1 for e in self._endpoints if e.enabled and e.trust_zone == "cloud_fallback"
            ),
            "endpoints": [
                {
                    "id": e.id,
                    "model": e.model,
                    "trust_zone": e.trust_zone,
                    "priority": e.priority,
                    "max_concurrency": e.max_concurrency,
                    "enabled": e.enabled,
                    "capabilities": sorted(e.capabilities),
                }
                for e in self._endpoints
            ],
        }


def load_secrets_subset(secrets_path: Path | str, wanted_keys: set[str]) -> dict[str, str]:
    """Load only explicitly named keys from a local secrets.env file."""
    out: dict[str, str] = {}
    path = Path(secrets_path)
    if not path.is_file():
        return out
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        s = line.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, v = s.split("=", 1)
        key = k.strip()
        if key in wanted_keys:
            out[key] = v.strip().strip('"').strip("'")
    return out
