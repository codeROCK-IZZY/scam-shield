"""Split the agency results by how complete each quote is. The combined check is deterministic, so this re-reads the
same verdicts as eval/reports/agency.json; nothing was changed between the two.

The groups come from the collector's notes, written before any scoring:
  partial  pages quoted only part of a message (the DC and Louisiana toll lines, "hi, how are you?", "do you want to
           get a coffee?", "Your account has now been put on hold", and the Rhode Island DMV text with the page's cuts)
  claims   the DC banking regulator lists these as "examples of false claims", not captured messages
  call     robocall transcripts
  whole    everything else labelled scam (texts and emails quoted in full, or as the page shows them)

    python eval/agency_breakdown.py
"""

from __future__ import annotations

import json
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from secondlook.detector import check  # noqa: E402

PARTIAL = {2, 3, 4, 5, 6, 7, 17, 18, 20, 42}
CLAIMS = {21, 22, 23, 24}


def group(i: int, e: dict[str, str]) -> str:
    if e["label"] != "scam":
        return "legit"
    if "robocall" in e["type"]:
        return "call"
    return "partial" if i in PARTIAL else "claims" if i in CLAIMS else "whole"


def main() -> None:
    items = json.loads((ROOT / "data" / "agency_examples.json").read_text(encoding="utf-8"))
    out: dict[str, dict[str, int]] = defaultdict(lambda: {"n": 0, "warned": 0, "scam": 0})
    for i, e in enumerate(items):
        v = check(e["text"]).verdict
        g = out[group(i, e)]
        g["n"] += 1
        g["warned"] += v != "low"
        g["scam"] += v == "scam"
    lines = ["| Group | Messages | Warned about | Called 'scam' |", "|---|---|---|---|"]
    for k in ("whole", "partial", "claims", "call", "legit"):
        g = out[k]
        lines.append(f"| {k} | {g['n']} | {g['warned']} ({100 * g['warned'] / g['n']:.0f}%) | {g['scam']} |")
    (ROOT / "eval" / "reports" / "agency_breakdown.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
