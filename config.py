"""
config.py - Central configuration for the AWS IAM Security Agent.

All tunables (model choice, retry/backoff behavior, verification loop
bounds, and the static-rule reference lists) live here so the rest of
the codebase never hardcodes a "magic" value.

Secrets (GROQ_API_KEY) are read from the environment. A local `.env`
file is supported via python-dotenv for convenience during development
-- see `.env.example` for the expected format. `.env` is git-ignored,
so no secret ever gets committed.
"""

import os
from typing import Final, List, Set

try:
    # Optional convenience for local development: if python-dotenv is
    # installed and a .env file is present, load it into os.environ.
    # The agent works fine without this as long as the real environment
    # variable is set (e.g. in CI or a container).
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:  # pragma: no cover - purely a dev-experience nicety
    pass


# --- API credentials & model selection -------------------------------------

GROQ_API_KEY: Final[str] = os.environ.get("GROQ_API_KEY", "")
MODEL: Final[str] = os.environ.get("IAM_AGENT_MODEL", "llama-3.3-70b-versatile")

# --- LLM sampling parameters -------------------------------------------------

LLM_TEMPERATURE: Final[float] = 0.1
CLASSIFY_MAX_TOKENS: Final[int] = 1024
REMEDIATE_MAX_TOKENS: Final[int] = 2048

# --- API retry / backoff -----------------------------------------------------

MAX_API_RETRIES: Final[int] = 4
INITIAL_BACKOFF_SEC: Final[float] = 2.0

# --- Self-verification loop bounds ------------------------------------------
#
# After remediation, the agent re-classifies its own output and, if still
# WEAK, tries again. The number of attempts scales with how many findings
# were reported (more findings -> more likely to need another pass) but is
# always clamped to [MIN_VERIFY_RETRIES, MAX_VERIFY_RETRIES].

MIN_VERIFY_RETRIES: Final[int] = 3
MAX_VERIFY_RETRIES: Final[int] = 5

# --- Static-analysis reference lists -----------------------------------------

# Account-level actions that AWS requires (or only supports) Resource:"*" for.
# These must NOT be flagged as an over-broad resource by the static checker.
ACCOUNT_LEVEL_ACTION_PREFIXES: Final[List[str]] = [
    "iam:List",
    "iam:GetAccountSummary",
    "iam:GetAccountPasswordPolicy",
    "s3:ListAllMyBuckets",
    "ec2:Describe",
    "sts:GetCallerIdentity",
]

# Actions that can escalate privileges and should always be paired with a
# Condition block (e.g. MFA, IP restriction) in a least-privilege policy.
PRIVILEGE_ESCALATION_ACTIONS: Final[Set[str]] = {
    "iam:CreateUser",
    "iam:CreateRole",
    "iam:CreatePolicy",
    "iam:AttachUserPolicy",
    "iam:AttachRolePolicy",
    "iam:AttachGroupPolicy",
    "iam:PutUserPolicy",
    "iam:PutRolePolicy",
    "iam:PutGroupPolicy",
    "iam:CreateAccessKey",
    "iam:CreateLoginProfile",
    "iam:UpdateAssumeRolePolicy",
    "iam:PassRole",
}


def require_api_key() -> str:
    """Return the configured Groq API key, raising a clear error if unset.

    Static-analysis code paths (tools.py) never need this. It's only
    called lazily, right before the first real API call, so that
    ``python -m pytest`` and the CLI's ``--help`` never fail just
    because no key is configured.

    Raises:
        RuntimeError: if GROQ_API_KEY is not set in the environment.
    """
    if not GROQ_API_KEY:
        raise RuntimeError(
            "GROQ_API_KEY is not set. Create a .env file (see .env.example) "
            "or export it in your shell, e.g.:\n"
            "    export GROQ_API_KEY='your-key-here'\n"
            "Get a free key at https://console.groq.com/keys"
        )
    return GROQ_API_KEY
