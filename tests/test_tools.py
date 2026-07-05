"""
Unit tests for tools.py.

Every test here is fast and requires no network access or API key --
that's the whole point of keeping this logic deterministic and separate
from the LLM calls (see tools.py's module docstring).
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from tools import is_full_admin, sanitize_policy, static_rule_check

# --- is_full_admin -----------------------------------------------------------

def test_full_admin_detected():
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
    }
    assert is_full_admin(policy) is True


def test_full_admin_not_triggered_by_service_wildcard():
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}],
    }
    assert is_full_admin(policy) is False


def test_full_admin_ignores_deny_statements():
    """A Deny with Action:*/Resource:* is a restriction, not full admin."""
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}],
    }
    assert is_full_admin(policy) is False


def test_full_admin_detected_among_multiple_statements():
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::bucket/*"},
            {"Effect": "Allow", "Action": "*", "Resource": "*"},
        ],
    }
    assert is_full_admin(policy) is True


def test_full_admin_handles_list_valued_fields():
    """Action/Resource can legally be a list containing '*' among others."""
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject", "*"], "Resource": ["*"]}],
    }
    assert is_full_admin(policy) is True


# --- static_rule_check ---------------------------------------------------------

def test_static_check_flags_missing_version():
    policy = {"Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]}
    result = static_rule_check(policy)
    assert any("Policy version" in f for f in result["static_flags"])


def test_static_check_flags_wildcard_action_and_resource():
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
    }
    result = static_rule_check(policy)
    assert result["has_issues"] is True
    joined = " ".join(result["static_flags"])
    assert "wildcard action" in joined
    assert "wildcard resource" in joined
    assert "full admin" in joined


def test_static_check_flags_missing_condition():
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"}],
    }
    result = static_rule_check(policy)
    assert any("without Condition" in f for f in result["static_flags"])


def test_static_check_no_issues_for_well_scoped_policy_with_condition():
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:GetObject"],
            "Resource": "arn:aws:s3:::my-bucket/*",
            "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
        }],
    }
    result = static_rule_check(policy)
    assert result["has_issues"] is False
    assert result["flag_count"] == 0


def test_static_check_flags_not_action_allow_as_dangerous():
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "NotAction": ["iam:DeleteUser"], "Resource": "*"}],
    }
    result = static_rule_check(policy)
    joined = " ".join(result["static_flags"])
    assert "NotAction+Allow" in joined
    assert result["has_issues"] is True


def test_static_check_treats_not_action_deny_as_informational_only():
    """NotAction+Deny is the legitimate MFA-enforcement pattern - INFO, not a problem."""
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Deny",
            "NotAction": "iam:*",
            "Resource": "*",
            "Condition": {"BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}},
        }],
    }
    result = static_rule_check(policy)
    assert result["has_issues"] is False
    assert any(f.startswith("INFO") for f in result["static_flags"])


def test_static_check_flags_privilege_escalation_action_without_condition():
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["iam:CreateUser"], "Resource": "*"}],
    }
    result = static_rule_check(policy)
    joined = " ".join(result["static_flags"])
    assert "privilege escalation risk" in joined


def test_static_check_does_not_flag_privilege_escalation_when_condition_present():
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["iam:CreateUser"],
            "Resource": "*",
            "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
        }],
    }
    result = static_rule_check(policy)
    joined = " ".join(result["static_flags"])
    assert "privilege escalation risk" not in joined


def test_static_check_flags_service_level_wildcard():
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "ec2:*",
            "Resource": "*",
            "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
        }],
    }
    result = static_rule_check(policy)
    assert any("service-level wildcard: ec2:*" in f for f in result["static_flags"])


def test_static_check_only_flags_the_offending_statement_index():
    """First statement is fine, second is bad -- flags must reference Statement[1]."""
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject"],
                "Resource": "arn:aws:s3:::b/*",
                "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
            },
            {"Effect": "Allow", "Action": "ec2:*", "Resource": "*"},
        ],
    }
    result = static_rule_check(policy)
    joined = " ".join(result["static_flags"])
    assert "Statement[0]" not in joined
    assert "Statement[1]" in joined


# --- sanitize_policy -----------------------------------------------------------

def test_sanitize_deduplicates_action_list_preserving_order():
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:PutObject", "s3:GetObject"],
            "Resource": "*",
        }],
    }
    result = sanitize_policy(policy)
    assert result["Statement"][0]["Action"] == ["s3:GetObject", "s3:PutObject"]


def test_sanitize_deduplicates_resource_list():
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "s3:GetObject",
            "Resource": ["arn:aws:s3:::b/*", "arn:aws:s3:::b/*"],
        }],
    }
    result = sanitize_policy(policy)
    assert result["Statement"][0]["Resource"] == ["arn:aws:s3:::b/*"]


def test_sanitize_leaves_string_valued_fields_untouched():
    """Only list-valued Action/Resource fields are deduplicated."""
    policy = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]}
    result = sanitize_policy(policy)
    assert result["Statement"][0]["Action"] == "s3:GetObject"


def test_sanitize_handles_policy_without_statement_key():
    policy = {"Version": "2012-10-17"}
    assert sanitize_policy(policy) == policy


def test_sanitize_does_not_mutate_the_original_policy():
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObject"], "Resource": "*"}],
    }
    original_action_list = policy["Statement"][0]["Action"]
    sanitize_policy(policy)
    assert original_action_list == ["s3:GetObject", "s3:GetObject"]
