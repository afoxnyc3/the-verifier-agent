"""Run the labelled findings through the real pipeline and score the verdicts.

    python evals/run_eval.py [--model ID] [--effort LEVEL] [--out FILE]

Run it on every change to the rules, the model, the effort level or the SDK,
and use it to compare models. It makes real model calls.

Two error kinds are counted apart because they are not equally bad:
  missed defect    a real defect the verifier refuted (lets a bug through)
  false alarm      a false finding the verifier confirmed (wastes a fix)

Exit code: 0 if neither happened, 1 otherwise.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from verifier_agent.locked import LockedConfig  # noqa: E402
from verifier_agent.pipeline import PipelineConfig, run_pipeline  # noqa: E402

GIT_ENV = {
    "PATH": "/usr/local/bin:/usr/bin:/bin", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null",
    "GIT_AUTHOR_NAME": "eval", "GIT_AUTHOR_EMAIL": "eval@example.invalid",
    "GIT_COMMITTER_NAME": "eval", "GIT_COMMITTER_EMAIL": "eval@example.invalid",
}


def git(root: Path, *args: str) -> str:
    done = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, env=GIT_ENV, check=True)
    return done.stdout.strip()


def score(expected: str, got: str) -> str:
    if expected == got:
        return "correct"
    if expected == "confirmed" and got == "refuted":
        return "missed_defect"
    if expected == "refuted" and got == "confirmed":
        return "false_alarm"
    if got == "unclear":
        return "over_cautious"
    return "overreach"  # gave a firm verdict where the repository cannot settle it


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--model")
    parser.add_argument("--effort")
    parser.add_argument("--out", help="write the full result JSON here")
    args = parser.parse_args()

    cases = json.loads((HERE / "cases.json").read_text(encoding="utf-8"))["cases"]
    agent = LockedConfig()
    if args.model:
        agent.model = args.model
    if args.effort:
        agent.effort = args.effort

    with tempfile.TemporaryDirectory(prefix="verifier-eval-") as scratch:
        root = Path(scratch) / "checkout"
        shutil.copytree(HERE / "fixture", root)
        git(root, "init", "-q", "-b", "main")
        git(root, "add", "-A")
        git(root, "commit", "-q", "-m", "fixture")
        sha = git(root, "rev-parse", "HEAD")
        findings = Path(scratch) / "findings.json"
        findings.write_text(json.dumps({
            "schema_version": 1, "source": "eval", "reviewed_sha": sha, "review_complete": True,
            "findings": [case["finding"] for case in cases],
        }), encoding="utf-8")
        report = asyncio.run(run_pipeline(PipelineConfig(root=root, findings_files=[findings], agent=agent)))

    by_id = {r.id: r for r in report.findings}
    rows, tally = [], {}
    for case in cases:
        result = by_id[f"eval:{case['finding']['id']}"]
        outcome = score(case["expected"], result.verdict)
        tally[outcome] = tally.get(outcome, 0) + 1
        rows.append({"id": case["finding"]["id"], "expected": case["expected"], "got": result.verdict,
                     "outcome": outcome, "attempts": result.attempts, "reason": result.reason,
                     "claimed_verdict": result.claimed_verdict})
    summary = {
        "utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "model": agent.model, "effort": agent.effort,
        "prompt_version": report.prompt_version, "sdk_version": report.sdk_version,
        "cases": len(cases), "tally": tally, "missed_defects": tally.get("missed_defect", 0),
        "false_alarms": tally.get("false_alarm", 0), "pipeline_status": report.status,
        "blockers": report.blockers, "agent_runs": len(report.agent_runs),
        "cost_usd_estimate": report.cost_usd_estimate, "seconds": report.seconds, "rows": rows,
    }
    if args.out:
        Path(args.out).write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    print(f"model={agent.model} effort={agent.effort} prompt={report.prompt_version} sdk={report.sdk_version}")
    for row in rows:
        flag = "" if row["outcome"] == "correct" else f"  <-- {row['outcome']}"
        print(f"  {row['id']:<4} expected {row['expected']:<10} got {row['got']:<10}{flag}")
    print(f"correct {tally.get('correct', 0)}/{len(cases)} | missed defects {summary['missed_defects']} | "
          f"false alarms {summary['false_alarms']} | over-cautious {tally.get('over_cautious', 0)} | "
          f"overreach {tally.get('overreach', 0)} | est. cost ${report.cost_usd_estimate:.2f} | {report.seconds}s")
    if report.blockers:
        print("blockers:", "; ".join(report.blockers))
    return 1 if summary["missed_defects"] or summary["false_alarms"] or report.blockers else 0


if __name__ == "__main__":
    sys.exit(main())
