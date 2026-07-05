# AWS IAM Security Agent

An LLM-powered agent that classifies AWS IAM policies as **WEAK** or **STRONG**, and automatically remediates weak ones — then re-checks its own fix in a self-verification loop before declaring success.

![CI](https://github.com/<omer-zaadi>/aws-iam-security-agent/actions/workflows/ci.yml/badge.svg)
![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)

## Why this exists

IAM policy review is one of the most common — and most tedious — cloud security tasks. A policy can look reasonable at a glance and still grant far more access than intended (`Action:*`, an unscoped `NotAction`, a sensitive action with no MFA condition). This agent automates the first pass of that review: it flags the issue, explains *why* it's a problem in AWS terms, proposes a fixed policy that preserves the original intent, and — critically — doesn't just trust its own fix. It re-classifies the remediated policy and retries if the fix wasn't actually good enough.

It's deliberately **not** "ask an LLM to look at some JSON." The design mixes deterministic rule-based checks with LLM judgment specifically so the risky, well-defined cases (full-admin access) never depend on a model's mood, while the nuanced cases (does this specific set of conditions constitute least-privilege?) get the LLM's reasoning.

## Architecture

**Agent loop** — the decision flow for a single policy:

![Agent loop diagram](docs/agent_loop.png)

**Control flow** — how the modules call each other:

![Control flow diagram](docs/control_flow.png)

### How it works

1. **Full-admin shortcut** (`tools.is_full_admin`) — if a statement grants `Action:*` + `Resource:*`, the agent skips the LLM entirely and applies a safe `Deny-all` template. There's no ambiguity to reason about here, so spending an API call on it would only add latency and cost.
2. **Static rule check** (`tools.static_rule_check`) — a fast, deterministic pass that flags wildcards, missing `Condition` blocks, dangerous `NotAction`/`NotResource` inversions, and privilege-escalation actions. This isn't a replacement for the LLM — it's *grounding evidence* handed to the LLM so it doesn't have to spot every issue from scratch in raw JSON.
3. **LLM classification** (`llm_client.llm_classify`) — given the policy and the static flags, the model returns `WEAK` or `STRONG` with specific findings and a one-line reason.
4. **Remediation + self-verification loop** — if `WEAK`, the model proposes a fix. The agent then re-runs the static check and re-classifies *its own fix*, retrying (up to a bounded number of attempts, scaled by how many findings there were) until it verifies `STRONG` or exhausts its budget. If the model returns malformed JSON or the API rate-limits, the loop stops gracefully and returns the best attempt with `verified: False` rather than crashing.

### Key design decisions

- **Hybrid static + LLM analysis**, not "LLM does everything." Deterministic checks catch the unambiguous cases cheaply and consistently; the LLM handles judgment calls (e.g. distinguishing a legitimate `NotAction`+`Deny` MFA-enforcement pattern from a dangerous `NotAction`+`Allow` inversion).
- **Bounded self-verification**, not blind trust in a single LLM pass. The agent checks its own remediation the same way it checked the original policy, and knows when to stop retrying instead of looping forever.
- **Prompts are data, not code** (`prompts.py`) — the classification rubric and remediation rules live in one file with their own docstring and references to AWS's official best-practices docs, so tuning agent behavior never means touching orchestration logic.
- **Fails loud, not silent** — a missing API key, an unreadable policy file, or a malformed model response all produce a specific, actionable error message instead of a stack trace or (worse) a silently wrong result.

## Project structure

```
aws-iam-security-agent/
├── agent.py            # Orchestrates classify -> remediate -> verify
├── tools.py            # Deterministic checks (no LLM, no network)
├── llm_client.py       # Groq API wrapper: retries, JSON extraction
├── prompts.py          # Classification rubric & remediation instructions
├── config.py           # Model choice, retry/backoff, thresholds
├── eval_dataset.py      # 10 hand-crafted policies with expected verdicts
├── main.py             # CLI: `eval` (regression suite) / `check` (one file)
├── tests/              # Unit tests - fully mocked, no API key required
├── docs/               # Architecture diagrams
├── examples/           # Sample policy JSON for trying the CLI
└── results/            # Reference output from the eval suite
```

## Installation

```bash
git clone https://github.com/<omer-zaadi>/aws-iam-security-agent.git
cd aws-iam-security-agent
python -m venv venv && source venv/bin/activate   # Windows: venv\Scripts\activate
pip install -r requirements.txt

cp .env.example .env
# then edit .env and set GROQ_API_KEY (free key: https://console.groq.com/keys)
```

## Usage

**Check a single policy file:**

```bash
python main.py check examples/sample_weak_policy.json
```

```bash
# save the full result as JSON instead of just printing it
python main.py check examples/sample_weak_policy.json -o result.json
```

**Run the full regression suite** (10 hand-crafted policies, prints a scorecard, saves to `results/eval_results.txt`):

```bash
python main.py eval
```

## Evaluation

`eval_dataset.py` includes the "easy" cases (bare `Action:*`) as well as the cases that are easy to get *wrong*: an account-level action that legitimately needs `Resource:*`, a `NotAction`+`Deny` MFA-enforcement pattern that looks dangerous but isn't, and a multi-statement policy where only the second statement is the problem. The most recent full run:

```
Policy                    Expected   Actual     Match    Time
------------------------------------------------------------
full_admin                WEAK       WEAK       yes      0.0s
service_wildcard          WEAK       WEAK       yes      2.12s
not_action_dangerous      WEAK       WEAK       yes      1.88s
no_condition_sensitive    WEAK       WEAK       yes      23.7s
multi_statement_weak      WEAK       WEAK       yes      15.17s
s3_read_only              STRONG     STRONG     yes      5.5s
least_privilege           STRONG     STRONG     yes      4.36s
lambda_scoped             STRONG     STRONG     yes      4.36s
deny_all                  STRONG     STRONG     yes      4.36s
notaction_deny_mfa        STRONG     STRONG     yes      4.36s
------------------------------------------------------------
Total: 10   Correct: 10/10   Agreement: 100.0%   Avg time: 6.58s
```

Full raw output (including every static-check flag, remediation, and verification pass): [`results/eval_results.txt`](results/eval_results.txt). Note this reflects one run against `llama-3.3-70b-versatile` via Groq — LLM classification is probabilistic, so re-running `python main.py eval` may occasionally differ, especially on the more nuanced policies.

## Testing

```bash
pytest -v
```

All 30+ unit tests mock `llm_classify`/`llm_remediate` and run fully offline — they check the agent's *decision-making* (when it skips the LLM, when it stops retrying, how it handles a malformed model response) rather than model accuracy, which is what the eval suite above is for. `tests/test_tools.py` covers the deterministic static-analysis logic directly.

## Limitations & possible extensions

- Classification quality is bounded by the underlying model; this is a decision-support tool, not a substitute for human review of high-risk policies.
- Only identity-based policies are handled — no support (yet) for resource-based policies, SCPs, or permission boundaries.
- Single LLM provider (Groq). `llm_client.py` is intentionally thin so swapping providers wouldn't touch `agent.py` or `prompts.py`.
- No persistence layer — this is a CLI tool, not a service. A natural next step would be an API wrapper that scans an entire AWS account via `boto3` and batches results.
- The self-verification loop tests *the agent's own remediation against the same model that wrote it* — it doesn't rule out an issue the model is systematically blind to. A second, independent policy-linting tool (e.g. AWS IAM Access Analyzer) in the loop would be a meaningful improvement.

## License

[MIT](LICENSE)
