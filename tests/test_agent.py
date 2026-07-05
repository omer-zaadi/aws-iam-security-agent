"""
Unit tests for agent.py's orchestration logic.

llm_classify / llm_remediate are mocked throughout -- these tests verify
the agent's *decision-making* (when to skip the LLM, when to stop
retrying, how it reacts to a malformed model response) rather than
actual model quality, which is what eval_dataset.py + main.py's `eval`
command are for instead.
"""

import json
import sys
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent.parent))

from agent import classify_policy

STRONG_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["s3:GetObject"],
        "Resource": "arn:aws:s3:::my-bucket/*",
        "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
    }],
}

WEAK_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}],
}

FULL_ADMIN_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
}

FIXED_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["s3:GetObject"],
        "Resource": "arn:aws:s3:::my-bucket/*",
        "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
    }],
}


def test_full_admin_never_calls_the_llm():
    with patch("agent.llm_classify") as mock_classify, patch("agent.llm_remediate") as mock_remediate:
        result = classify_policy(FULL_ADMIN_POLICY)

    mock_classify.assert_not_called()
    mock_remediate.assert_not_called()
    assert result["classification"] == "WEAK"
    assert result["auto_remediable"] is False
    assert result["remediated_policy"]["Statement"][0]["Effect"] == "Deny"


def test_strong_policy_skips_remediation():
    with patch("agent.llm_classify", return_value={"classification": "STRONG", "findings": [], "reason": "fine"}) as mock_classify, \
         patch("agent.llm_remediate") as mock_remediate:
        result = classify_policy(STRONG_POLICY)

    mock_classify.assert_called_once()
    mock_remediate.assert_not_called()
    assert result["classification"] == "STRONG"
    assert "remediated_policy" not in result


def test_weak_policy_verified_on_first_remediation_attempt():
    classify_responses = [
        {"classification": "WEAK", "findings": ["wildcard everywhere"], "reason": "too broad"},
        {"classification": "STRONG", "findings": [], "reason": "fixed"},  # verification pass
    ]
    with patch("agent.llm_classify", side_effect=classify_responses), \
         patch("agent.llm_remediate", return_value={
             "remediated_policy": FIXED_POLICY,
             "changes": ["scoped to one bucket"],
             "reasoning": "least privilege",
         }):
        result = classify_policy(WEAK_POLICY)

    assert result["classification"] == "WEAK"
    assert result["verified"] is True
    assert result["remediated_policy"] == FIXED_POLICY
    assert result["remaining_findings"] == []


def test_weak_policy_best_effort_when_never_verifies():
    """If the model keeps returning WEAK, the loop stops at max attempts
    and returns the last attempt with verified=False instead of looping forever."""
    always_weak = {"classification": "WEAK", "findings": ["still bad"], "reason": "nope"}
    with patch("agent.llm_classify", side_effect=[
                   {"classification": "WEAK", "findings": ["f1", "f2", "f3"], "reason": "initial"},
               ] + [always_weak] * 10), \
         patch("agent.llm_remediate", return_value={"remediated_policy": WEAK_POLICY, "changes": [], "reasoning": ""}):
        result = classify_policy(WEAK_POLICY)

    assert result["classification"] == "WEAK"
    assert result["verified"] is False
    assert result["remaining_findings"] == ["still bad"]


def test_malformed_llm_response_during_verification_stops_gracefully():
    """A JSONDecodeError from the model mid-loop must not crash classify_policy;
    it should return the best-effort result instead of propagating the exception."""
    classify_responses = [
        {"classification": "WEAK", "findings": ["f1"], "reason": "initial"},  # first classification
        json.JSONDecodeError("bad json", "doc", 0),  # re-classify inside verification loop blows up
    ]
    with patch("agent.llm_classify", side_effect=classify_responses), \
         patch("agent.llm_remediate", return_value={"remediated_policy": WEAK_POLICY, "changes": [], "reasoning": ""}):
        result = classify_policy(WEAK_POLICY)

    assert result["classification"] == "WEAK"
    assert result["verified"] is False


def test_static_flags_are_always_included_in_the_result():
    with patch("agent.llm_classify", return_value={"classification": "STRONG", "findings": [], "reason": "fine"}), \
         patch("agent.llm_remediate"):
        result = classify_policy(STRONG_POLICY)

    assert "static_flags" in result
    assert result["static_flags"] == []
