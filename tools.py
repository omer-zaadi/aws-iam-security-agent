"""
tools.py - Deterministic, non-LLM building blocks for the agent.

Everything in this module is pure Python logic operating on plain dicts.
None of it calls the network, which is what makes it fast, free, and
easy to unit-test in isolation (see tests/test_tools.py) -- the static
checker and the full-admin shortcut are what keep the agent's behavior
grounded and auditable instead of depending entirely on an LLM's
judgment.
"""

from typing import Any, Dict, List, Union

from config import PRIVILEGE_ESCALATION_ACTIONS

# An IAM policy document, as a plain (already-parsed) JSON dict.
IAMPolicy = Dict[str, Any]
IAMStatement = Dict[str, Any]


def _to_list(value: Union[str, List[str], None]) -> List[str]:
    """Normalize an IAM Action/Resource field to a list.

    IAM allows these fields to be either a single string or a list of
    strings. Downstream code always wants a list.
    """
    if isinstance(value, str):
        return [value]
    return value if value else []


def _dedup_ordered(items: List[str]) -> List[str]:
    """Remove duplicates from a list while preserving first-seen order."""
    seen = set()
    out: List[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def is_full_admin(policy: IAMPolicy) -> bool:
    """Return True if any Allow statement grants Action:* + Resource:*.

    This is the single most dangerous IAM misconfiguration (unrestricted
    administrator access), so it gets a dedicated, deterministic shortcut
    in agent.py rather than being left to LLM judgment: the fix (deny-all
    pending manual review) is always the same regardless of "intent", so
    there's nothing for an LLM classification/remediation round-trip to add.
    """
    for stmt in policy.get("Statement", []):
        if stmt.get("Effect") != "Allow":
            continue
        actions = _to_list(stmt.get("Action", ""))
        resources = _to_list(stmt.get("Resource", ""))
        if "*" in actions and "*" in resources:
            return True
    return False


def static_rule_check(policy: IAMPolicy) -> Dict[str, Any]:
    """Run fast, deterministic IAM best-practice checks on a policy.

    This acts as (a) a cheap pre-filter that gives the LLM classifier
    concrete, grounded evidence instead of having to spot every issue
    itself from scratch, and (b) the pass/fail signal used by the
    self-verification loop after remediation.

    Returns:
        A dict with:
            static_flags: list[str] -- human-readable flags, each
                prefixed with a severity (CRITICAL/HIGH/WARNING/INFO).
            has_issues: bool -- True if any CRITICAL or HIGH flag fired.
            flag_count: int -- total number of flags raised.
    """
    flags: List[str] = []

    version = policy.get("Version", "")
    if version != "2012-10-17":
        flags.append(f"WARNING: Policy version is '{version}', expected '2012-10-17'")

    for i, stmt in enumerate(policy.get("Statement", [])):
        effect = stmt.get("Effect", "")
        actions = _to_list(stmt.get("Action", ""))
        resources = _to_list(stmt.get("Resource", ""))
        has_condition = stmt.get("Condition") is not None
        tag = f"Statement[{i}]"

        if effect == "Allow":
            if "*" in actions:
                flags.append(f"CRITICAL: {tag} - wildcard action '*' in Allow")
            if "*" in resources:
                flags.append(f"CRITICAL: {tag} - wildcard resource '*' in Allow")
            if "*" in actions and "*" in resources:
                flags.append(f"CRITICAL: {tag} - full admin (Action:* + Resource:*)")
            if not has_condition:
                flags.append(f"WARNING: {tag} - Allow without Condition block")

            # NotAction+Allow is dangerous; NotAction+Deny is fine (see below).
            if "NotAction" in stmt:
                flags.append(
                    f"HIGH: {tag} - NotAction+Allow grants everything "
                    f"except listed actions (dangerous inversion per AWS docs)"
                )
            if "NotResource" in stmt:
                flags.append(
                    f"HIGH: {tag} - NotResource+Allow applies to everything "
                    f"except listed resources (dangerous inversion)"
                )

            # Privilege escalation actions without a Condition block.
            if not has_condition:
                for a in actions:
                    if a in PRIVILEGE_ESCALATION_ACTIONS:
                        flags.append(f"HIGH: {tag} - privilege escalation risk: '{a}' without Condition")

            # Service-level wildcards like s3:*, ec2:*.
            for a in actions:
                if isinstance(a, str) and a.endswith(":*"):
                    flags.append(f"HIGH: {tag} - service-level wildcard: {a}")

        elif effect == "Deny" and "NotAction" in stmt:
            # NotAction+Deny is a legitimate AWS pattern (e.g. enforcing MFA
            # on everything except a login/MFA-setup action). It restricts
            # access rather than granting it, so this is informational only.
            flags.append(f"INFO: {tag} - NotAction+Deny (legitimate MFA enforcement pattern)")

    return {
        "static_flags": flags,
        "has_issues": any(f.startswith(("CRITICAL", "HIGH")) for f in flags),
        "flag_count": len(flags),
    }


def sanitize_policy(policy: IAMPolicy) -> IAMPolicy:
    """Deduplicate Action/Resource (and NotAction/NotResource) lists.

    LLM-generated remediations occasionally repeat an action or resource
    ARN across a fix-then-refix cycle. This is a cheap, deterministic
    cleanup pass applied after every remediation before it's shown to the
    user or re-classified, so noise never compounds across verification
    loop iterations.
    """
    if "Statement" not in policy:
        return policy

    out = dict(policy)
    cleaned: List[IAMStatement] = []

    for stmt in out["Statement"]:
        stmt = dict(stmt)
        for key in ("Action", "NotAction", "Resource", "NotResource"):
            if key in stmt and isinstance(stmt[key], list):
                stmt[key] = _dedup_ordered(stmt[key])
        cleaned.append(stmt)

    out["Statement"] = cleaned
    return out
