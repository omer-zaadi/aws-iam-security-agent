"""
llm_client.py - Thin wrapper around the Groq chat-completions API.

Responsibilities kept deliberately narrow:
  1. Call the model with retry/backoff on rate limits.
  2. Coerce whatever text comes back into a JSON dict, tolerating the
     usual LLM quirks (markdown code fences, stray prose around the JSON).
  3. Expose two agent-facing functions: llm_classify and llm_remediate.

No IAM domain logic lives here -- that's in prompts.py (what to ask) and
agent.py (what to do with the answer). Keeping this file "dumb" makes it
easy to swap providers later without touching the rest of the codebase.
"""

import json
import re
import time
from typing import Any, Dict, List, Optional

from groq import Groq

try:
    # Groq's SDK mirrors the OpenAI SDK's exception hierarchy. Catching
    # these specific classes (rather than string-matching the error
    # message) is more reliable across SDK versions -- but we degrade
    # gracefully if they ever get renamed/removed upstream.
    from groq import APIStatusError, RateLimitError
except ImportError:  # pragma: no cover - defensive against SDK changes
    APIStatusError = RateLimitError = ()  # type: ignore[assignment]

from config import (
    CLASSIFY_MAX_TOKENS,
    INITIAL_BACKOFF_SEC,
    LLM_TEMPERATURE,
    MAX_API_RETRIES,
    MODEL,
    REMEDIATE_MAX_TOKENS,
    require_api_key,
)
from prompts import CLASSIFICATION_CRITERIA, REMEDIATION_PROMPT

ChatMessage = Dict[str, str]

_client: Optional[Groq] = None


def _get_client() -> Groq:
    """Lazily construct the Groq client on first real use.

    Deferred so that importing this module (e.g. for unit tests that
    mock llm_classify/llm_remediate directly) never requires an API key.
    """
    global _client
    if _client is None:
        _client = Groq(api_key=require_api_key())
    return _client


def _is_rate_limit_error(err: Exception) -> bool:
    """Best-effort detection of a rate-limit error across SDK versions."""
    if RateLimitError and isinstance(err, RateLimitError):
        return True
    if APIStatusError and isinstance(err, APIStatusError):
        status = getattr(err, "status_code", None)
        if status == 429:
            return True
    text = str(err)
    return "rate_limit" in text or "429" in text


def _call_with_backoff(messages: List[ChatMessage], max_tokens: int = 1024) -> str:
    """Call the chat completion endpoint, retrying on rate limits.

    Uses exponential backoff (INITIAL_BACKOFF_SEC, doubling each retry)
    for up to MAX_API_RETRIES attempts. Non-rate-limit errors (auth,
    bad request, connection errors, etc.) are raised immediately since
    retrying them would just fail the same way again.

    Raises:
        The underlying Groq/API exception if all retries are exhausted
        or a non-retryable error occurs.
    """
    wait = INITIAL_BACKOFF_SEC
    client = _get_client()

    for attempt in range(1, MAX_API_RETRIES + 1):
        try:
            resp = client.chat.completions.create(
                model=MODEL,
                messages=messages,
                temperature=LLM_TEMPERATURE,
                max_tokens=max_tokens,
            )
            content = resp.choices[0].message.content
            return content.strip() if content else ""

        except Exception as e:
            if _is_rate_limit_error(e):
                if attempt < MAX_API_RETRIES:
                    print(f"    rate limit, retrying in {wait}s ({attempt + 1}/{MAX_API_RETRIES})")
                    time.sleep(wait)
                    wait *= 2
                    continue
                print("    rate limit, no retries left")
            raise


def _extract_json(raw: str) -> Dict[str, Any]:
    """Parse a JSON object out of a raw LLM response string.

    Handles the common failure modes of LLM "JSON-only" outputs:
      - wrapped in ```json ... ``` or ``` ... ``` fences
      - surrounded by extra prose the model added despite instructions

    Raises:
        json.JSONDecodeError: if no valid JSON object can be found at all.
            Callers (agent.py) treat this as a signal to stop the
            verification loop rather than crash the whole run.
    """
    text = re.sub(r"^```(?:json)?\s*\n?", "", raw.strip(), flags=re.IGNORECASE)
    text = re.sub(r"\n?\s*```\s*$", "", text.strip())

    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass

    match = re.search(r"\{.*\}", text, re.DOTALL)
    if match:
        return json.loads(match.group())

    raise json.JSONDecodeError("no JSON found in LLM response", raw, 0)


def llm_classify(policy: Dict[str, Any], static_context: Dict[str, Any]) -> Dict[str, Any]:
    """Ask the LLM to classify a policy as WEAK or STRONG.

    Args:
        policy: the IAM policy document to classify.
        static_context: output of tools.static_rule_check(policy), passed
            in as grounding evidence so the model doesn't have to spot
            every wildcard/missing-condition issue purely from the raw JSON.

    Returns:
        Parsed JSON dict with at least "classification", "findings", and
        "reason" keys (see prompts.CLASSIFICATION_CRITERIA for the schema
        requested of the model).
    """
    msg = f"""
Analyze this AWS IAM policy:

POLICY:
{json.dumps(policy, indent=2)}

STATIC PRE-CHECK FLAGS (from automated scanner):
{json.dumps(static_context['static_flags'], indent=2)}

Apply the classification criteria and return your JSON verdict.
"""
    raw = _call_with_backoff(
        messages=[
            {"role": "system", "content": CLASSIFICATION_CRITERIA},
            {"role": "user", "content": msg},
        ],
        max_tokens=CLASSIFY_MAX_TOKENS,
    )
    return _extract_json(raw)


def llm_remediate(policy: Dict[str, Any], findings: List[str]) -> Dict[str, Any]:
    """Ask the LLM to produce a fixed version of a WEAK policy.

    Args:
        policy: the original (or previous-attempt) IAM policy document.
        findings: the list of specific issues to address, as reported by
            llm_classify.

    Returns:
        Parsed JSON dict with "remediated_policy", "changes", and
        "reasoning" keys (see prompts.REMEDIATION_PROMPT for the schema
        requested of the model).
    """
    msg = f"""
This IAM policy was classified as WEAK with the following findings:

FINDINGS:
{json.dumps(findings, indent=2)}

ORIGINAL POLICY:
{json.dumps(policy, indent=2)}

Produce a remediated version that fixes all findings while preserving intent.
Return your JSON response.
"""
    raw = _call_with_backoff(
        messages=[
            {"role": "system", "content": REMEDIATION_PROMPT},
            {"role": "user", "content": msg},
        ],
        max_tokens=REMEDIATE_MAX_TOKENS,
    )
    return _extract_json(raw)
