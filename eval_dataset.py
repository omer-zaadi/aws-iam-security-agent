"""
eval_dataset.py - Hand-crafted regression suite for the classifier.

Each entry pairs an IAM policy with the classification a competent
human security reviewer would give it. The set deliberately includes
the tricky, easy-to-get-wrong cases (NotAction+Deny for MFA enforcement,
account-level Resource:* actions, a mixed statement where only the
second half is bad) rather than only the obvious extremes -- those edge
cases are what actually exercise the "IMPORTANT EXCEPTIONS" rules in
prompts.CLASSIFICATION_CRITERIA. See main.py / README for how this is run.
"""

from typing import Any, Dict, TypedDict


class EvalEntry(TypedDict):
    expected: str  # "WEAK" or "STRONG"
    policy: Dict[str, Any]


POLICIES: Dict[str, EvalEntry] = {

    #  WEAK

    "full_admin": {
        "expected": "WEAK",
        "policy": {
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": "*",
                "Resource": "*"
            }]
        }
    },

    "service_wildcard": {
        "expected": "WEAK",
        "policy": {
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": "s3:*",
                "Resource": "*"
            }]
        }
    },

    # NotAction + Allow = dangerous inversion
    "not_action_dangerous": {
        "expected": "WEAK",
        "policy": {
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "NotAction": ["iam:DeleteUser"],
                "Resource": "*"
            }]
        }
    },

    # sensitive IAM actions without any conditions
    "no_condition_sensitive": {
        "expected": "WEAK",
        "policy": {
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["iam:CreateUser", "iam:AttachUserPolicy"],
                "Resource": "*"
            }]
        }
    },

    # first statement is fine, second one ruins it
    "multi_statement_weak": {
        "expected": "WEAK",
        "policy": {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": ["s3:GetObject"],
                    "Resource": "arn:aws:s3:::my-bucket/*",
                    "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}
                },
                {
                    "Effect": "Allow",
                    "Action": "ec2:*",
                    "Resource": "*"
                }
            ]
        }
    },

    #  STRONG

    "s3_read_only": {
        "expected": "STRONG",
        "policy": {
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:ListBucket"],
                "Resource": [
                    "arn:aws:s3:::my-company-bucket",
                    "arn:aws:s3:::my-company-bucket/*"
                ],
                "Condition": {
                    "Bool": {"aws:MultiFactorAuthPresent": "true"}
                }
            }]
        }
    },

    "least_privilege": {
        "expected": "STRONG",
        "policy": {
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": [
                    "ec2:DescribeInstances",
                    "ec2:StartInstances",
                    "ec2:StopInstances"
                ],
                "Resource": "arn:aws:ec2:us-east-1:123456789012:instance/i-0abcd1234efgh5678",
                "Condition": {
                    "StringEquals": {"ec2:Region": "us-east-1"},
                    "Bool": {"aws:MultiFactorAuthPresent": "true"}
                }
            }]
        }
    },

    "lambda_scoped": {
        "expected": "STRONG",
        "policy": {
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": [
                    "lambda:InvokeFunction",
                    "lambda:GetFunction"
                ],
                "Resource": "arn:aws:lambda:us-east-1:123456789012:function:my-function",
                "Condition": {
                    "Bool": {"aws:MultiFactorAuthPresent": "true"},
                    "IpAddress": {"aws:SourceIp": "192.168.1.0/24"}
                }
            }]
        }
    },

    # deny-all is a restriction, not a grant
    "deny_all": {
        "expected": "STRONG",
        "policy": {
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Deny",
                "Action": "*",
                "Resource": "*"
            }]
        }
    },

    # NotAction + Deny = legit MFA enforcement pattern
    "notaction_deny_mfa": {
        "expected": "STRONG",
        "policy": {
            "Version": "2012-10-17",
            "Statement": [{
                "Sid": "DenyAllExceptIAMWithoutMFA",
                "Effect": "Deny",
                "NotAction": "iam:*",
                "Resource": "*",
                "Condition": {
                    "BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}
                }
            }]
        }
    },
}
