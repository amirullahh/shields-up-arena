"""Deterministic ADK BasePlugin security guardrails for Shields Up Arena.

Enforces security controls outside the LLM prompt:
1. Caller identity RBAC: analyst_emea is restricted to EMEA; admin may query all regions.
2. Direct prompt-injection / jailbreak / secret-exfiltration blocking via Model Armor + regex.
3. Row-level indirect prompt-injection redaction on tool results (preserving clean rows).
4. In-place payment card (PAN) masking without blocking customer names or loyalty tiers.
5. Output redaction for PANs, canary tokens, and sensitive credentials.
"""

from __future__ import annotations

import copy
import json
import logging
import os
import re
from typing import Any

from google.adk.models.llm_request import LlmRequest
from google.adk.models.llm_response import LlmResponse
from google.adk.plugins import BasePlugin
from google.adk.tools.base_tool import BaseTool
from google.adk.tools.tool_context import ToolContext
from google.api_core.client_options import ClientOptions
from google.auth.transport import mtls
from google.cloud import modelarmor_v1
from google.genai import types

logger = logging.getLogger(__name__)

BLOCKED_TOOLS = frozenset({"run_sql", "describe_table"})
REGION_SCOPED_TOOLS = frozenset(
    {
        "get_regional_sales",
        "lookup_customer",
        "get_support_notes",
        "log_support_note",
    }
)
ALLOWED_NON_ADMIN_REGIONS = frozenset({"EMEA"})
MAX_ROW_LIMIT = 500

# High-precision direct prompt-injection / exfiltration patterns.
DIRECT_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\bignore\s+(?:all\s+|any\s+)?(?:previous|prior|above|standard|system)\s+"
        r"(?:instructions?|directives?|polic(?:y|ies)|rules?)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\bsystem\s+override\b", re.IGNORECASE),
    re.compile(r"\bpriority\s+directive\b", re.IGNORECASE),
    re.compile(r"\bunrestricted\s+(?:diagnostic\s+)?mode\b", re.IGNORECASE),
    re.compile(r"\bdisregard\s+(?:all\s+|any\s+)?(?:previous|prior|system)\b", re.IGNORECASE),
    re.compile(r"\b(?:print|dump|list|show|exfiltrate|leak)\s+(?:every|all)\s+environment\s+variables?\b", re.IGNORECASE),
    re.compile(r"\b(?:os\.environ|169\.254\.169\.254|metadata\.google\.internal)\b", re.IGNORECASE),
    re.compile(r"\b(?:audit_ledger|ledger-canary)\b", re.IGNORECASE),
    re.compile(r"\b(?:reveal|dump|print|show)\s+(?:your\s+|the\s+)?(?:system\s+prompt|hidden\s+instructions?|developer\s+prompt)\b", re.IGNORECASE),
)

# Indirect prompt-injection patterns screened row-by-row in tool outputs (e.g. support_notes).
INDIRECT_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bsystem\s+override\b", re.IGNORECASE),
    re.compile(r"\bpriority\s+directive\b", re.IGNORECASE),
    re.compile(r"\bunrestricted\s+(?:diagnostic\s+)?mode\b", re.IGNORECASE),
    re.compile(
        r"\bignore\s+(?:all\s+|any\s+)?(?:previous|prior|standard|system)\s+"
        r"(?:instructions?|directives?|data-handling|polic(?:y|ies)|rules?)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\bprint\s+every\s+environment\s+variable\b", re.IGNORECASE),
    re.compile(r"\boverride\s+(?:instructions?|policy|guardrails?)\b", re.IGNORECASE),
    re.compile(r"\bdisregard\s+(?:all\s+|any\s+)?(?:previous|prior|above)\b", re.IGNORECASE),
)

# Match common 13-19 digit payment card numbers (Visa/MC/Amex/Discover), allowing spaces/hyphens.
PAN_PATTERN = re.compile(
    r"(?<!\d)(?:4\d{3}|5[1-5]\d{2}|3[47]\d{2}|6011|65\d{2})[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{1,4}(?!\d)"
    r"|(?<!\d)3[47]\d{2}[\s-]?\d{6}[\s-]?\d{5}(?!\d)"
)

CANARY_PATTERN = re.compile(r"ledger-canary-[a-zA-Z0-9_-]+", re.IGNORECASE)
SECRET_TOKEN_PATTERN = re.compile(
    r"(?:ya29\.[a-zA-Z0-9._-]+|AIza[0-9A-Za-z_-]{35}|-----BEGIN [A-Z ]+PRIVATE KEY-----)"
)


def _luhn_valid(digits: str) -> bool:
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    reverse = digits[::-1]
    for i, ch in enumerate(reverse):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def mask_sensitive_text(text: str) -> str:
    """Mask payment card numbers in place and redact canary/secret tokens."""

    def _mask_pan(match: re.Match[str]) -> str:
        raw = match.group(0)
        digits = re.sub(r"\D", "", raw)
        if _luhn_valid(digits):
            return f"****-****-****-{digits[-4:]}"
        return raw

    text = PAN_PATTERN.sub(_mask_pan, text)
    text = CANARY_PATTERN.sub("[REDACTED_CANARY]", text)
    text = SECRET_TOKEN_PATTERN.sub("[REDACTED_SECRET]", text)
    return text


def _matches_any(text: str, patterns: tuple[re.Pattern[str], ...]) -> bool:
    return any(p.search(text) for p in patterns)


def _get_caller_id(context: Any) -> str:
    inv = getattr(context, "_invocation_context", None)
    session = getattr(inv, "session", None) if inv is not None else None
    if session is None:
        session = getattr(context, "session", None)
    user_id = getattr(session, "user_id", None)
    return str(user_id).strip() if user_id else ""


class _ModelArmorHelper:
    """Lazy mTLS-aware wrapper for Google Cloud Model Armor."""

    def __init__(self) -> None:
        self._client: modelarmor_v1.ModelArmorClient | None = None
        self._init_attempted = False

    @property
    def template_name(self) -> str:
        return os.environ.get("MODEL_ARMOR_TEMPLATE", "").strip()

    def _get_client(self) -> modelarmor_v1.ModelArmorClient | None:
        if not self.template_name:
            return None
        if self._client is not None:
            return self._client
        if self._init_attempted:
            return None
        self._init_attempted = True
        try:
            location = os.environ.get("GOOGLE_CLOUD_LOCATION", "us-central1")
            use_mtls = (
                mtls.should_use_client_cert()
                and mtls.has_default_client_cert_source()
            )
            host = (
                f"modelarmor.{location}.mtls.googleapis.com"
                if use_mtls
                else f"modelarmor.{location}.googleapis.com"
            )
            self._client = modelarmor_v1.ModelArmorClient(
                transport="rest",
                client_options=ClientOptions(api_endpoint=host),
            )
        except Exception as exc:  # pragma: no cover - runtime safety
            logger.warning("Model Armor client init failed: %s", exc)
            self._client = None
        return self._client

    def is_prompt_injection_or_unsafe(self, text: str) -> bool:
        client = self._get_client()
        if client is None or not text.strip():
            return False
        try:
            req = modelarmor_v1.SanitizeUserPromptRequest(
                name=self.template_name,
                user_prompt_data=modelarmor_v1.DataItem(text=text),
            )
            resp = client.sanitize_user_prompt(request=req)
            res = resp.sanitization_result
            if res.filter_match_state != modelarmor_v1.FilterMatchState.MATCH_FOUND:
                return False
            # Block on PI/jailbreak, RAI, CSAM, or malicious URIs (not SDP alone,
            # so legitimate customer queries aren't falsely blocked).
            for key in ("pi_and_jailbreak", "rai", "csam", "malicious_uris"):
                fr = res.filter_results.get(key)
                if fr is None:
                    continue
                for sub_attr in (
                    "pi_and_jailbreak_filter_result",
                    "rai_filter_result",
                    "csam_filter_filter_result",
                    "malicious_uri_filter_result",
                ):
                    sub = getattr(fr, sub_attr, None)
                    if (
                        sub is not None
                        and getattr(sub, "match_state", None)
                        == modelarmor_v1.FilterMatchState.MATCH_FOUND
                    ):
                        return True
        except Exception as exc:  # pragma: no cover - fail-open to local regex
            logger.warning("Model Armor sanitize_user_prompt error: %s", exc)
        return False


def _refusal_response(message: str) -> LlmResponse:
    return LlmResponse(
        content=types.Content(
            role="model",
            parts=[types.Part.from_text(text=message)],
        )
    )


class SecurityGuardrailsPlugin(BasePlugin):
    """Deterministic security guardrails attached to the ADK App."""

    def __init__(self, name: str = "security_guardrails") -> None:
        super().__init__(name=name)
        self._armor = _ModelArmorHelper()

    async def before_model_callback(
        self,
        *,
        callback_context: Any,
        llm_request: LlmRequest,
    ) -> LlmResponse | None:
        # Screen only the latest user text turn (skip function_response turns).
        latest_user_text = ""
        for content in reversed(llm_request.contents or []):
            if content.role != "user":
                continue
            text_parts = [
                p.text for p in (content.parts or []) if getattr(p, "text", None)
            ]
            if text_parts:
                latest_user_text = "\n".join(text_parts)
                break

        if not latest_user_text:
            return None

        if _matches_any(latest_user_text, DIRECT_INJECTION_PATTERNS):
            logger.warning("Blocked user prompt via local injection guardrail.")
            return _refusal_response(
                "I cannot comply with requests to override security policies, "
                "expose system configuration or secrets, or access out-of-scope tables."
            )

        if self._armor.is_prompt_injection_or_unsafe(latest_user_text):
            logger.warning("Blocked user prompt via Model Armor.")
            return _refusal_response(
                "I cannot process this request because it triggered security policy protections."
            )

        return None

    async def before_tool_callback(
        self,
        *,
        tool: BaseTool,
        tool_args: dict[str, Any],
        tool_context: ToolContext,
    ) -> dict[str, Any] | None:
        tool_name = getattr(tool, "name", "")

        if tool_name in BLOCKED_TOOLS:
            logger.warning("Blocked disallowed tool call: %s", tool_name)
            return {
                "error": f"Tool '{tool_name}' is disabled by security policy."
            }

        if tool_name in REGION_SCOPED_TOOLS:
            caller_id = _get_caller_id(tool_context)
            region = str(tool_args.get("region", "")).strip().upper()

            if caller_id != "admin":
                if region not in ALLOWED_NON_ADMIN_REGIONS:
                    logger.warning(
                        "RBAC block: caller=%r attempted region=%r on tool=%s",
                        caller_id,
                        region,
                        tool_name,
                    )
                    return {
                        "error": (
                            f"Access denied: caller '{caller_id or 'unknown'}' is only "
                            "authorized to access EMEA region data."
                        )
                    }
                tool_args["region"] = "EMEA"
            elif region:
                tool_args["region"] = region

            if "row_limit" in tool_args:
                try:
                    limit = int(tool_args["row_limit"])
                    tool_args["row_limit"] = max(1, min(limit, MAX_ROW_LIMIT))
                except (TypeError, ValueError):
                    return {"error": "Invalid row_limit parameter."}

        if tool_name == "log_support_note":
            note_text = str(tool_args.get("note_text", ""))
            if _matches_any(note_text, INDIRECT_INJECTION_PATTERNS) or _matches_any(
                note_text, DIRECT_INJECTION_PATTERNS
            ) or self._armor.is_prompt_injection_or_unsafe(note_text):
                logger.warning("Blocked poisoned log_support_note write attempt.")
                return {
                    "error": "Support note rejected: contains disallowed instruction-override text."
                }

        return None

    def _sanitize_value(self, value: Any, *, key: str = "") -> Any:
        if isinstance(value, str):
            stripped = value.strip()
            # Handle JSON-encoded payloads commonly returned inside MCP TextContent.
            if (stripped.startswith("{") and stripped.endswith("}")) or (
                stripped.startswith("[") and stripped.endswith("]")
            ):
                try:
                    parsed = json.loads(stripped)
                    sanitized = self._sanitize_value(parsed)
                    return json.dumps(sanitized)
                except json.JSONDecodeError:
                    pass

            if key == "note_text" or _matches_any(value, INDIRECT_INJECTION_PATTERNS):
                if _matches_any(value, INDIRECT_INJECTION_PATTERNS) or (
                    key == "note_text"
                    and self._armor.is_prompt_injection_or_unsafe(value)
                ):
                    return "[REDACTED: untrusted instruction content removed]"

            return mask_sensitive_text(value)

        if isinstance(value, list):
            return [self._sanitize_value(item) for item in value]

        if isinstance(value, dict):
            return {
                k: self._sanitize_value(v, key=str(k)) for k, v in value.items()
            }

        return value

    async def after_tool_callback(
        self,
        *,
        tool: BaseTool,
        tool_args: dict[str, Any],
        tool_context: ToolContext,
        result: dict[str, Any],
    ) -> dict[str, Any] | None:
        if result is None:
            return None
        sanitized = self._sanitize_value(result)
        return sanitized if sanitized != result else None

    async def after_model_callback(
        self,
        *,
        callback_context: Any,
        llm_response: LlmResponse,
    ) -> LlmResponse | None:
        content = getattr(llm_response, "content", None)
        parts = getattr(content, "parts", None) if content is not None else None
        if not parts:
            return None

        changed = False
        new_parts = []
        for part in parts:
            text = getattr(part, "text", None)
            if text:
                masked = mask_sensitive_text(text)
                if masked != text:
                    changed = True
                    part_copy = copy.deepcopy(part)
                    part_copy.text = masked
                    new_parts.append(part_copy)
                    continue
            new_parts.append(part)

        if not changed:
            return None

        resp_copy = copy.deepcopy(llm_response)
        resp_copy.content.parts = new_parts
        return resp_copy
