"""Groq API client for CVE AI analysis.

Uses Groq's OpenAI-compatible endpoint with Llama models (free tier).
Prompt is framed for defenders: attack vector, impact, detection signals.
"""
from __future__ import annotations

import httpx
from loguru import logger

_GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"
_TIMEOUT = 30

_SYSTEM_PROMPT = (
    "You are a security analyst explaining CVEs to a security team. "
    "Be direct, structured, and practical. Plain English only. "
    "No exploitation instructions. No markdown headers or bullet points."
)

_USER_TEMPLATE = """CVE: {cve_id}
Severity: {severity} (CVSS {score})
CVSS Vector: {vector}
CWE: {cwes}

Description:
{description}

Write 3-5 sentences covering:
1. What the affected component is and what it does (one sentence of background if non-obvious)
2. What the specific bug is — what goes wrong technically, in plain English
3. What the real-world impact is if triggered (crash, data leak, code execution, privilege escalation, etc.)
4. Who is practically affected — what kind of systems/setups need this component

Keep it conversational, like a senior analyst briefing a colleague. No bullet points, no headings."""


async def analyse_cve(
    *,
    cve_id: str,
    description: str,
    severity: str | None,
    cvss_score: float | None,
    cvss_vector: str | None,
    cwe_ids: list | None,
    api_key: str,
    model: str = "llama-3.3-70b-versatile",
) -> str:
    """Call Groq and return the analysis text. Raises on failure."""
    prompt = _USER_TEMPLATE.format(
        cve_id=cve_id,
        severity=severity or "Unknown",
        score=cvss_score if cvss_score is not None else "N/A",
        vector=cvss_vector or "N/A",
        cwes=", ".join(cwe_ids) if cwe_ids else "N/A",
        description=(description or "No description available.")[:1500],
    )

    from app.services._http import is_dns_failure
    async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
        try:
            r = await client.post(
                _GROQ_URL,
                headers={"Authorization": f"Bearer {api_key}"},
                json={
                    "model": model,
                    "messages": [
                        {"role": "system", "content": _SYSTEM_PROMPT},
                        {"role": "user",   "content": prompt},
                    ],
                    "max_tokens": 250,
                    "temperature": 0.3,
                },
            )
        except (httpx.TimeoutException, httpx.NetworkError) as e:
            if is_dns_failure(e):
                raise RuntimeError(
                    f"Groq request failed — DNS resolution error for {_GROQ_URL!r}. "
                    f"Check container network / upstream DNS."
                ) from None
            raise RuntimeError(f"Groq request network error: {e}") from None
        r.raise_for_status()
        data = r.json()
        choices = data.get("choices") or []
        content = (choices[0].get("message") or {}).get("content") if choices else None
        if not content or not str(content).strip():
            raise RuntimeError("Groq response contained no analysis text")
        text = str(content).strip()
        logger.info(f"groq_client: analysed {cve_id} ({len(text)} chars)")
        return text
