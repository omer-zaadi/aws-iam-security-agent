"""
agent.py - Orchestrates the classify -> remediate -> verify agent loop.

This is the only module that decides *what to do*; tools.py provides
deterministic building blocks and llm_client.py provides the model
calls. See docs/agent_loop.png for the full decision flow.

High-level flow for classify_policy():
    1. Full-admin shortcut (deterministic, no LLM call).
    2. Static rule check -> grounding evidence for the LLM.
    3. LLM classification (WEAK / STRONG).
    4. If WEAK: LLM remediation, then a self-verification loop that
       re-classifies the fix and retries remediation if it's still weak.
"""

import json
from typing import Any, Dict, List, Tuple

from config import MAX_VERIFY_RETRIES, MIN_VERIFY_RETRIES
from llm_client import llm_classify, llm_remediate
from tools import IAMPolicy, is_full_admin, sanitize_policy, static_rule_check

# A policy with only this statement blocks every action on every resource.
# Used as the deterministic fallback when a full-admin policy is detected
# and there's no safe way to infer what access was actually intended.
DENY_ALL_TEMPLATE: IAMPolicy = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "DenyAllPendingReview",
        "Effect": "Deny",
        "Action": "*",
        "Resource": "*"
    }]
}


def _handle_full_admin(policy: IAMPolicy, static_context: Dict[str, Any]) -> Dict[str, Any]:
    """Build the result for a policy that grants unrestricted access.

    No LLM call is made: the fix for "Action:* + Resource:*" is always
    "block everything pending manual review" regardless of the policy's
    presumed intent, so there's nothing for a model to add here except
    latency and cost.
    """
    return {
        "original_policy": policy,
        "classification": "WEAK",
        "reason": "Full admin policy grants unrestricted access to all AWS services.",
        "findings": [
            "Action:* grants every possible AWS action",
            "Resource:* applies to every resource in the account",
            "No Condition block - no MFA or IP restrictions",
            "Violates least-privilege principle completely",
        ],
        "static_flags": static_context["static_flags"],
        "remediated_policy": DENY_ALL_TEMPLATE,
        "changes": [
            "Replaced full-admin policy with safe Deny-all template",
            "All access blocked pending manual review",
            "Use AWS IAM Access Analyzer to identify required permissions",
            "Replace Deny-all with scoped Allow statements based on actual usage",
        ],
        "remediation_reasoning": (
            "Cannot automatically scope a full-admin policy because the "
            "intended use case is unknown. Safest option is deny-all until "
            "a human defines least-privilege permissions via IAM Access Analyzer."
        ),
        "verified": False,
        "auto_remediable": False,
        "remaining_findings": ["Manual review required - replace Deny-all with scoped policy"],
    }


def _run_verification_loop(
    remediation_result: Dict[str, Any],
    classification_findings: List[str],
) -> Tuple[IAMPolicy, bool, List[str]]:
    """Re-classify a remediated policy and retry the fix if still weak.

    The number of attempts scales with how many findings were originally
    reported (more findings -> allow more rounds), clamped to
    [MIN_VERIFY_RETRIES, MAX_VERIFY_RETRIES]. The loop stops early on:
      - a STRONG re-classification (success),
      - a malformed LLM response (JSONDecodeError/KeyError), or
      - a rate-limit/API error,
    in which case the best version produced so far is returned with
    verified=False rather than crashing the whole run.

    Args:
        remediation_result: output of llm_remediate() for the first fix.
        classification_findings: findings from the original classification,
            used only to size the retry budget and as the initial
            "remaining findings" value if the loop never runs.

    Returns:
        (final_policy, verified, remaining_findings)
    """
    n_findings = len(classification_findings)
    max_attempts = min(max(MIN_VERIFY_RETRIES, n_findings), MAX_VERIFY_RETRIES)

    print(f"  Verifying remediation (up to {max_attempts} attempts)...")

    current = sanitize_policy(remediation_result.get("remediated_policy", {}))
    remaining = classification_findings

    for i in range(1, max_attempts + 1):
        print(f"    attempt {i}/{max_attempts}")

        try:
            st = static_rule_check(current)
            print(f"    static flags: {st['flag_count']}")

            res = llm_classify(current, st)

            if res.get("classification") == "STRONG":
                print("    passed")
                return current, True, []

            remaining = res.get("findings", [])
            print(f"    still weak ({len(remaining)} findings)")

            if i < max_attempts:
                fix = llm_remediate(current, remaining)
                current = sanitize_policy(fix.get("remediated_policy", current))

        except (json.JSONDecodeError, KeyError) as e:
            print(f"    bad LLM response ({e}), stopping")
            break

        except Exception as e:
            if "rate_limit" in str(e) or "429" in str(e):
                print("    rate limit hit, stopping")
            else:
                print(f"    error: {e}")
            break

    print("  could not verify, returning best version")
    return current, False, remaining


def classify_policy(policy: IAMPolicy) -> Dict[str, Any]:
    """Classify an IAM policy as WEAK/STRONG and remediate it if WEAK.

    This is the single public entry point into the agent. See
    docs/agent_loop.png for the decision flow this function implements.

    Args:
        policy: a parsed AWS IAM policy document (dict).

    Returns:
        A result dict always containing "original_policy",
        "classification", "reason", "findings", and "static_flags".
        When the policy is WEAK, it additionally contains
        "remediated_policy", "changes", "remediation_reasoning",
        "verified", and "remaining_findings".
    """
    print("\n--- IAM Policy Classification ---")

    # Deterministic full-admin shortcut -- skips the LLM entirely.
    if is_full_admin(policy):
        print("  full admin detected, skipping LLM")
        return _handle_full_admin(policy, static_rule_check(policy))

    # Static pre-check: cheap, deterministic evidence handed to the LLM.
    static_ctx = static_rule_check(policy)
    print(f"  static check: {static_ctx['flag_count']} flag(s)")
    for f in static_ctx["static_flags"]:
        print(f"    {f}")

    # LLM classification.
    cls = llm_classify(policy, static_ctx)
    verdict = cls.get("classification", "UNKNOWN")
    print(f"  verdict: {verdict}")

    # Remediate + self-verify if the policy came back weak.
    remediation = None
    if verdict == "WEAK":
        print("  running remediation...")
        findings = cls.get("findings", [])
        remediation = llm_remediate(policy, findings)

        final, verified, remaining = _run_verification_loop(remediation, findings)
        remediation["remediated_policy"] = final
        remediation["verified"] = verified
        remediation["remaining_findings"] = remaining
    else:
        print("  policy is strong, nothing to fix")

    # Assemble the final result.
    result: Dict[str, Any] = {
        "original_policy": policy,
        "classification": verdict,
        "reason": cls.get("reason", ""),
        "findings": cls.get("findings", []),
        "static_flags": static_ctx["static_flags"],
    }

    if remediation:
        result["remediated_policy"] = sanitize_policy(remediation.get("remediated_policy", {}))
        result["changes"] = remediation.get("changes", [])
        result["remediation_reasoning"] = remediation.get("reasoning", "")
        result["verified"] = remediation.get("verified", False)
        result["remaining_findings"] = remediation.get("remaining_findings", [])

    return result
