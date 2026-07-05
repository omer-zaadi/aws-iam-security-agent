"""
main.py - Command-line entry point for the AWS IAM Security Agent.

Two subcommands:

    python main.py eval
        Runs the full regression suite in eval_dataset.py against the
        live LLM, prints a per-policy breakdown + summary, and tees
        everything to results/eval_results.txt.

    python main.py check path/to/policy.json [-o output.json]
        Classifies (and, if needed, remediates) a single policy file.
        Prints the result; optionally writes it as JSON to -o/--output.

Both subcommands require GROQ_API_KEY to be set (see .env.example) --
this is validated up front with a clear error message rather than
letting the first API call fail with a cryptic auth error.
"""

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, NoReturn

from agent import classify_policy
from config import require_api_key
from eval_dataset import POLICIES

RESULTS_FILE = Path(__file__).parent / "results" / "eval_results.txt"


class TeeWriter:
    """Duplicate everything written to stdout into a file as well."""

    def __init__(self, filepath: Path) -> None:
        self.terminal = sys.stdout
        filepath.parent.mkdir(parents=True, exist_ok=True)
        self.file = open(filepath, "w", encoding="utf-8")

    def write(self, text: str) -> None:
        self.terminal.write(text)
        self.file.write(text)

    def flush(self) -> None:
        self.terminal.flush()
        self.file.flush()

    def close(self) -> None:
        self.file.close()


def print_result(result: Dict[str, Any]) -> None:
    """Pretty-print a single classify_policy() result to stdout."""
    verdict = result["classification"]
    label = "WEAK" if verdict == "WEAK" else "STRONG"

    print(f"\n  Classification: {label}")
    print(f"  Reason: {result['reason']}")

    if result.get("findings"):
        print("  Findings:")
        for f in result["findings"]:
            print(f"    - {f}")

    # Full-admin case: deterministic deny-all, no verification loop was run.
    if result.get("auto_remediable") is False:
        print("\n  Auto-remediation not possible (full admin)")
        if result.get("remediated_policy"):
            print("  Deny-all template applied:")
            print(json.dumps(result["remediated_policy"], indent=2))
        if result.get("changes"):
            print("  Changes:")
            for c in result["changes"]:
                print(f"    - {c}")
        if result.get("remediation_reasoning"):
            print(f"  Reasoning: {result['remediation_reasoning']}")
        return

    # Normal LLM-remediation case.
    if result.get("remediated_policy") is not None:
        verified = result.get("verified", False)
        if verified:
            print("\n  Verification: PASSED")
        else:
            print("\n  Verification: FAILED")
            for issue in result.get("remaining_findings", []):
                print(f"    - {issue}")

        print("\n  Remediated Policy:")
        print(json.dumps(result["remediated_policy"], indent=2))

        if result.get("changes"):
            print("  Changes:")
            for c in result["changes"]:
                print(f"    - {c}")

        if result.get("remediation_reasoning"):
            print(f"  Reasoning: {result['remediation_reasoning']}")


def run_evaluation() -> None:
    """Run classify_policy() over the whole eval_dataset.POLICIES set."""
    results: List[Dict[str, Any]] = []

    for name, entry in POLICIES.items():
        policy = entry["policy"]
        expected = entry["expected"]

        print(f"\n\n{'=' * 50}")
        print(f"  {name}  (expected: {expected})")
        print(f"{'=' * 50}")

        t0 = time.time()
        result = classify_policy(policy)
        dt = round(time.time() - t0, 2)

        result["time_seconds"] = dt
        result["expected"] = expected
        result["name"] = name

        print_result(result)

        actual = result.get("classification", "UNKNOWN")
        match = actual == expected
        results.append({
            "name": name,
            "expected": expected,
            "actual": actual,
            "match": match,
            "time_s": dt,
            "verified": result.get("verified"),
        })

    # Summary table.
    total = len(results)
    n_correct = sum(1 for r in results if r["match"])
    avg_t = round(sum(r["time_s"] for r in results) / total, 2)
    agreement = round((n_correct / total) * 100, 1)

    print(f"\n\n{'=' * 50}")
    print("  Evaluation Summary")
    print(f"{'=' * 50}")

    print(f"\n  {'Policy':<25} {'Expected':<10} {'Actual':<10} {'Match':<8} Time")
    print(f"  {'-' * 60}")
    for r in results:
        ok = "yes" if r["match"] else "NO"
        print(f"  {r['name']:<25} {r['expected']:<10} {r['actual']:<10} {ok:<8} {r['time_s']}s")

    print(f"  {'-' * 60}")
    print(f"\n  Total:      {total}")
    print(f"  Correct:    {n_correct}/{total}")
    print(f"  Agreement:  {agreement}%")
    print(f"  Avg time:   {avg_t}s")

    if n_correct < total:
        missed = [r["name"] for r in results if not r["match"]]
        print(f"  Misclassified: {missed}")


def cmd_eval(_args: argparse.Namespace) -> None:
    """Handler for `main.py eval`."""
    require_api_key()
    tee = TeeWriter(RESULTS_FILE)
    sys.stdout = tee
    try:
        run_evaluation()
    finally:
        sys.stdout = tee.terminal
        tee.close()
    print(f"\nResults saved to {RESULTS_FILE}")


def cmd_check(args: argparse.Namespace) -> None:
    """Handler for `main.py check <policy.json>`."""
    require_api_key()

    policy_path = Path(args.policy_file)
    if not policy_path.exists():
        _fail(f"Policy file not found: {policy_path}")

    try:
        policy = json.loads(policy_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        _fail(f"'{policy_path}' is not valid JSON: {e}")

    if not isinstance(policy, dict) or "Statement" not in policy:
        _fail(f"'{policy_path}' doesn't look like an IAM policy document (missing 'Statement').")

    result = classify_policy(policy)
    print_result(result)

    if args.output:
        out_path = Path(args.output)
        out_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
        print(f"\nFull result saved to {out_path}")


def _fail(message: str) -> NoReturn:
    print(f"Error: {message}", file=sys.stderr)
    sys.exit(1)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="main.py",
        description="AWS IAM Security Agent - classify and auto-remediate IAM policies.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    eval_parser = subparsers.add_parser("eval", help="Run the full regression suite (eval_dataset.py).")
    eval_parser.set_defaults(func=cmd_eval)

    check_parser = subparsers.add_parser("check", help="Classify a single policy JSON file.")
    check_parser.add_argument("policy_file", help="Path to an IAM policy JSON file.")
    check_parser.add_argument("-o", "--output", help="Optional path to save the full JSON result.")
    check_parser.set_defaults(func=cmd_check)

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    try:
        args.func(args)
    except RuntimeError as e:
        # Raised by config.require_api_key() for a missing GROQ_API_KEY.
        _fail(str(e))


if __name__ == "__main__":
    main()
