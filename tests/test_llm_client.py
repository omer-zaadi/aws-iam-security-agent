"""
Unit tests for llm_client._extract_json.

This is the function that absorbs an LLM's inevitable formatting quirks
(markdown fences, stray prose) before the rest of the agent ever sees a
dict. It's pure string/JSON logic, so it's tested directly with no
mocking and no API key required -- importing llm_client is safe without
GROQ_API_KEY set because the Groq client is constructed lazily
(see llm_client._get_client).
"""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from llm_client import _extract_json


def test_extract_json_plain():
    raw = '{"classification": "STRONG", "findings": [], "reason": "ok"}'
    assert _extract_json(raw) == {"classification": "STRONG", "findings": [], "reason": "ok"}


def test_extract_json_with_json_fence():
    raw = '```json\n{"classification": "WEAK", "findings": ["a"]}\n```'
    assert _extract_json(raw) == {"classification": "WEAK", "findings": ["a"]}


def test_extract_json_with_plain_fence_no_language_tag():
    raw = '```\n{"classification": "WEAK"}\n```'
    assert _extract_json(raw) == {"classification": "WEAK"}


def test_extract_json_with_surrounding_prose():
    raw = 'Sure, here is the analysis:\n{"classification": "STRONG"}\nLet me know if you need more.'
    assert _extract_json(raw) == {"classification": "STRONG"}


def test_extract_json_handles_nested_objects():
    payload = {"remediated_policy": {"Version": "2012-10-17", "Statement": [{"Effect": "Deny"}]}, "changes": ["x"]}
    raw = f"```json\n{json.dumps(payload)}\n```"
    assert _extract_json(raw) == payload


def test_extract_json_raises_when_no_json_present():
    with pytest.raises(json.JSONDecodeError):
        _extract_json("I cannot analyze this policy.")
