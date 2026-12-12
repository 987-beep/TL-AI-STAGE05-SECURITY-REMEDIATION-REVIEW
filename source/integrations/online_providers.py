"""Real online AI provider adapters with explicit per-request CloudConsent & allowlist (fail-closed)."""

from __future__ import annotations

import hashlib
import logging
import os
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

import httpx

from src.integrations.free_router_policy import FreeRouterPolicy

logger = logging.getLogger("tl_ai.online_providers")


class ProviderError(RuntimeError):
    """Base error for online provider calls."""


class ProviderRateLimitError(ProviderError):
    """Raised when a free-tier provider returns HTTP 429 / quota exhaustion."""


class ProviderUnavailableError(ProviderError):
    """Raised on timeout, network failure, or missing credentials."""


@dataclass
class CloudConsent:
    """Explicit, per-request, revocable user authorization for cloud transmission."""

    consent_id: str
    user_id: str
    approved: bool
    approved_provider_id: str
    approved_content_sha256: str
    revoked: bool = False
    granted_ts: float = field(default_factory=time.time)

    @classmethod
    def grant_for_query(
        cls,
        consent_id: str,
        user_id: str,
        provider_id: str,
        user_query: str,
    ) -> "CloudConsent":
        digest = hashlib.sha256(user_query.strip().encode("utf-8")).hexdigest()
        return cls(
            consent_id=consent_id,
            user_id=user_id,
            approved=True,
            approved_provider_id=provider_id,
            approved_content_sha256=digest,
        )

    def revoke(self) -> None:
        self.revoked = True


@dataclass(frozen=True)
class CloudContextPayload:
    """Explicit allowlist-only payload permitted for external cloud inference."""

    user_query: str
    language: str = "en"
    approved_public_context: Tuple[str, ...] = ()


@dataclass
class OnlineProviderSpec:
    provider_id: str
    display_name: str
    is_free_tier: bool
    env_key_name: str
    default_model: str
    enabled: bool = True
    cooldown_until: float = 0.0
    last_error: Optional[str] = None
    max_requests_per_min: int = 15

    def has_credentials(self) -> bool:
        return bool(os.environ.get(self.env_key_name, "").strip())

    def is_available(self, now: Optional[float] = None) -> bool:
        t = time.time() if now is None else now
        return self.enabled and self.has_credentials() and t >= self.cooldown_until


@dataclass
class ProviderResponse:
    provider_id: str
    is_free_tier: bool
    text: str
    latency_ms: float


_SENSITIVE_PATTERN = re.compile(
    r"(biometric_template|face_embedding|sface_vector|voiceprint|cryptprotectdata|"
    r"ghp_[A-Za-z0-9_]{10,}|github_pat_[A-Za-z0-9_]{10,}|AIzaSy[A-Za-z0-9_-]{20,}|"
    r"sk-[A-Za-z0-9]{16,}|-----BEGIN\s+[A-Z ]*PRIVATE KEY-----|\[private_memory\])",
    re.IGNORECASE,
)


def validate_cloud_consent_and_build_prompt(
    payload: CloudContextPayload,
    consent: Optional[CloudConsent],
    requesting_user_id: str,
) -> str:
    """Fail-closed gate: requires valid, unrevoked, content-bound CloudConsent AND clean allowlist."""
    if not isinstance(payload, CloudContextPayload):
        raise PermissionError("Cloud transmission blocked: payload must be CloudContextPayload")
    if not isinstance(consent, CloudConsent):
        raise PermissionError("Cloud transmission blocked: explicit CloudConsent object required")
    if not consent.approved or consent.revoked:
        raise PermissionError("Cloud transmission blocked: consent denied or revoked")
    if consent.user_id != requesting_user_id:
        raise PermissionError("Cloud transmission blocked: consent user_id mismatch")
    if not payload.user_query or not payload.user_query.strip():
        raise ValueError("Cloud query cannot be empty")

    actual_hash = hashlib.sha256(payload.user_query.strip().encode("utf-8")).hexdigest()
    if consent.approved_content_sha256 != actual_hash:
        raise PermissionError("Cloud transmission blocked: consent does not match requested content")

    for item in [payload.user_query] + list(payload.approved_public_context):
        if not isinstance(item, str) or _SENSITIVE_PATTERN.search(item):
            logger.warning("Cloud privacy gate blocked sensitive content for provider=%s", consent.approved_provider_id)
            raise PermissionError("Cloud transmission blocked: sensitive/biometric/credential data detected")

    ctx_block = "\n".join(f"- {c}" for c in payload.approved_public_context)
    if ctx_block:
        return f"Language: {payload.language}\nApproved Context:\n{ctx_block}\nUser Query: {payload.user_query.strip()}"
    return f"Language: {payload.language}\nUser Query: {payload.user_query.strip()}"


def build_provider_request(
    provider: OnlineProviderSpec,
    prompt: str,
    api_key: str,
) -> Tuple[str, Dict[str, str], Dict[str, Any]]:
    if provider.provider_id == "gemini_free":
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{provider.default_model}:generateContent"
        headers = {"x-goog-api-key": api_key, "Content-Type": "application/json"}
        body: Dict[str, Any] = {
            "contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {"temperature": 0.2, "maxOutputTokens": 256},
        }
        return url, headers, body

    if provider.provider_id == "groq_free":
        url = "https://api.groq.com/openai/v1/chat/completions"
        headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
        body = {
            "model": provider.default_model,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0.2,
            "max_tokens": 256,
        }
        return url, headers, body

    if provider.provider_id == "openrouter_free":
        url = "https://openrouter.ai/api/v1/chat/completions"
        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "X-Title": "TL AI SYSTEM",
        }
        body = {
            "model": provider.default_model,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0.2,
            "max_tokens": 256,
        }
        return url, headers, body

    raise ProviderUnavailableError(f"Unsupported provider_id: {provider.provider_id}")


def parse_provider_response(provider: OnlineProviderSpec, status_code: int, data: Dict[str, Any]) -> str:
    if status_code == 429:
        raise ProviderRateLimitError(f"{provider.provider_id} rate-limited (HTTP 429)")
    if status_code >= 400:
        raise ProviderUnavailableError(f"{provider.provider_id} HTTP {status_code}")

    if provider.provider_id == "gemini_free":
        cands = data.get("candidates") or []
        if not cands:
            raise ProviderUnavailableError("Gemini response missing candidates")
        parts = ((cands[0].get("content") or {}).get("parts")) or []
        text = "".join(str(p.get("text", "")) for p in parts).strip()
        if not text:
            raise ProviderUnavailableError("Gemini response returned empty text")
        return text

    choices = data.get("choices") or []
    if not choices:
        raise ProviderUnavailableError(f"{provider.provider_id} response missing choices")
    text = str(((choices[0].get("message") or {}).get("content")) or "").strip()
    if not text:
        raise ProviderUnavailableError(f"{provider.provider_id} returned empty text")
    return text


def default_httpx_transport(provider: OnlineProviderSpec, prompt: str, timeout_s: float) -> str:
    api_key = os.environ.get(provider.env_key_name, "").strip()
    if not api_key:
        raise ProviderUnavailableError(f"Missing credential env var: {provider.env_key_name}")
    url, headers, body = build_provider_request(provider, prompt, api_key)
    with httpx.Client(timeout=timeout_s) as client:
        resp = client.post(url, headers=headers, json=body)
    try:
        data = resp.json()
    except Exception:
        data = {}
    return parse_provider_response(provider, resp.status_code, data)


class ProviderRouter:
    """Enforces explicit per-request CloudConsent; never silently switches to an unapproved provider."""

    def __init__(
        self,
        policy: Optional[FreeRouterPolicy] = None,
        providers: Optional[List[OnlineProviderSpec]] = None,
        transport: Optional[Callable[[OnlineProviderSpec, str, float], str]] = None,
    ) -> None:
        self.policy = policy or FreeRouterPolicy()
        self.providers: Dict[str, OnlineProviderSpec] = {}
        for p in providers or [
            OnlineProviderSpec("gemini_free", "Google Gemini API Free Tier", True, "GEMINI_API_KEY", "gemini-2.5-flash"),
            OnlineProviderSpec("groq_free", "GroqCloud Free Tier", True, "GROQ_API_KEY", "llama-3.1-8b-instant"),
            OnlineProviderSpec("openrouter_free", "OpenRouter Free Models", True, "OPENROUTER_API_KEY", "meta-llama/llama-3.2-3b-instruct:free"),
        ]:
            self.providers[p.provider_id] = p
        self._transport = transport if transport is not None else default_httpx_transport

    def any_free_available(self) -> bool:
        now = time.time()
        return any(p.is_free_tier and p.is_available(now) for p in self.providers.values())

    def list_status(self) -> List[Dict[str, object]]:
        now = time.time()
        return [
            {
                "provider_id": p.provider_id,
                "display_name": p.display_name,
                "default_model": p.default_model,
                "is_free_tier": p.is_free_tier,
                "enabled": p.enabled,
                "has_credentials": p.has_credentials(),
                "available": p.is_available(now),
                "last_error": p.last_error,
            }
            for p in self.providers.values()
        ]

    def call_free_online(
        self,
        payload: CloudContextPayload,
        consent: Optional[CloudConsent],
        requesting_user_id: str,
        timeout_s: float = 15.0,
    ) -> ProviderResponse:
        clean_prompt = validate_cloud_consent_and_build_prompt(payload, consent, requesting_user_id)
        assert consent is not None
        prov = self.providers.get(consent.approved_provider_id)
        if prov is None or not prov.is_free_tier or not prov.is_available():
            raise ProviderUnavailableError(
                f"Approved provider '{consent.approved_provider_id}' is unavailable; silent switching to another provider is blocked."
            )

        t0 = time.perf_counter()
        try:
            text = self._transport(prov, clean_prompt, timeout_s)
            prov.last_error = None
            return ProviderResponse(
                provider_id=prov.provider_id,
                is_free_tier=True,
                text=text,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )
        except ProviderRateLimitError as e:
            prov.cooldown_until = time.time() + 60.0
            prov.last_error = type(e).__name__
            logger.warning("Approved provider %s rate-limited; cooling down 60s", prov.provider_id)
            raise
        except Exception as e:
            prov.last_error = type(e).__name__
            logger.warning("Approved provider %s failed: %s", prov.provider_id, type(e).__name__)
            raise ProviderUnavailableError(f"Approved provider {prov.provider_id} failed: {type(e).__name__}") from e
