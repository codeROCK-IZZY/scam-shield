"""Measure Second Look on one evaluation set and write eval/reports/<set>.json and .md.

Sets:
  dev      the dev split (used while building; thresholds were picked here)
  test     the held-out split; run once, at the end, with --final
  modern   40 ordinary modern texts written before any detection code; became a development set after the first run
  holdout  40 more ordinary modern texts, frozen after that first run and before any fix; run once, with --final
  agency   scam and real messages quoted verbatim by US government agencies (data/agency_examples.json); run once, --final

Variants: rules (red flags and link checks only), text (the trained text model alone, at its dev-picked threshold),
combined (the app's default: signs plus the text model as corroboration),
and with --review, combined plus the AI second opinion (free models; small sets only).

    python eval/evaluate.py dev
    python eval/evaluate.py agency --review
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from secondlook.detector import check  # noqa: E402
from secondlook.model import load, text_logit  # noqa: E402

REPORTS = ROOT / "eval" / "reports"


def rows_for(name: str) -> list[dict[str, str]]:
    """Each row: text, label ('scam' | 'spam' | 'ordinary'), kind."""
    if name in ("dev", "test"):
        data = list(csv.DictReader((ROOT / "data" / "sms_phishing_5971.csv").open(encoding="utf-8", errors="replace")))
        split = json.loads((ROOT / "data" / "split.json").read_text(encoding="utf-8"))["split"]
        lab = {"ham": "ordinary", "smishing": "scam", "spam": "spam"}
        return [{"text": r["TEXT"], "label": lab[r["LABEL"].strip().lower()], "kind": r["LABEL"].strip().lower()}
                for i, r in enumerate(data) if split[str(i)] == name]  # fmt: skip
    if name in ("modern", "holdout"):
        file = "modern_legit.json" if name == "modern" else "modern_legit_holdout.json"
        msgs = json.loads((ROOT / "data" / file).read_text(encoding="utf-8"))["messages"]
        return [{"text": m["text"], "label": "ordinary", "kind": m["type"]} for m in msgs]
    if name == "agency":
        items = json.loads((ROOT / "data" / "agency_examples.json").read_text(encoding="utf-8"))
        items = items["examples"] if isinstance(items, dict) else items

        # Robocall transcripts are scored as their own group: Second Look is built for texts and emails.
        def label(e: dict[str, str]) -> str:
            if e["label"] != "scam":
                return "ordinary"
            return "scam_call" if "robocall" in e.get("type", "") else "scam"

        return [{"text": e["text"], "label": label(e), "kind": e.get("type", "")} for e in items]
    raise SystemExit(f"unknown set {name}")


def wilson(k: int, n: int) -> list[float]:
    if n == 0:
        return [0.0, 0.0]
    p, z = k / n, 1.96
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(max(0.0, c - h), 4), round(min(1.0, c + h), 4)]


def auc(pos: list[float], neg: list[float]) -> float | None:
    if not pos or not neg:
        return None
    allv = sorted([(v, 1) for v in pos] + [(v, 0) for v in neg])
    ranks: list[float] = [0.0] * len(allv)
    i = 0
    while i < len(allv):
        j = i
        while j + 1 < len(allv) and allv[j + 1][0] == allv[i][0]:
            j += 1
        for k in range(i, j + 1):
            ranks[k] = (i + j) / 2 + 1
        i = j + 1
    rsum = sum(r for r, (_, y) in zip(ranks, allv, strict=True) if y == 1)
    return round((rsum - len(pos) * (len(pos) + 1) / 2) / (len(pos) * len(neg)), 4)


def run_variant(variant: str, rows: list[dict[str, str]], checker: Any = None) -> list[dict[str, Any]]:
    m = load()
    out = []
    for r in rows:
        if variant == "text":
            z = text_logit(r["text"], m)
            score = 1 / (1 + math.exp(-z))
            verdict, flags = ("scam" if score >= m["agree_threshold"] else "low"), []  # one threshold, alone
        elif variant == "review":
            res = checker.run(r["text"])
            score, verdict, flags = res["score"], res["verdict"], [f["id"] for f in res["flags"]]
            r = {**r, "review_status": res["review"].get("status")}
        else:
            res = check(r["text"], use_model=variant == "combined")
            score, verdict, flags = res.score, res.verdict, [f.id for f in res.flags]
        out.append({**r, "score": score, "verdict": verdict, "flags": flags})
    return out


def summarize(results: list[dict[str, Any]]) -> dict[str, Any]:
    by: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in results:
        by[r["label"]].append(r)
    s: dict[str, Any] = {}
    for label, rs in sorted(by.items()):
        n = len(rs)
        warned = sum(r["verdict"] != "low" for r in rs)
        scam = sum(r["verdict"] == "scam" for r in rs)
        s[label] = {"n": n, "warned": warned, "warned_rate": round(warned / n, 4), "warned_ci95": wilson(warned, n),
                    "scam_verdict": scam, "scam_verdict_rate": round(scam / n, 4), "scam_verdict_ci95": wilson(scam, n)}  # fmt: skip
    pos = [r["score"] for r in results if r["label"] != "ordinary"]
    neg = [r["score"] for r in results if r["label"] == "ordinary"]
    s["auc_suspicious_vs_ordinary"] = auc(pos, neg)
    return s


def flag_table(results: list[dict[str, Any]]) -> dict[str, dict[str, float]]:
    counts: dict[str, Counter[str]] = defaultdict(Counter)
    n = Counter(r["label"] for r in results)
    for r in results:
        for f in set(r["flags"]):
            counts[f][r["label"]] += 1
    return {f: {lab: round(c[lab] / n[lab], 4) for lab in n} for f, c in sorted(counts.items())}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("set", choices=["dev", "test", "modern", "holdout", "agency"])
    ap.add_argument("--final", action="store_true", help="required for the held-out test set")
    ap.add_argument("--review", action="store_true", help="also run the AI second opinion (needs a free model key)")
    a = ap.parse_args()
    if a.set in ("test", "holdout", "agency") and not a.final:
        raise SystemExit(f"The {a.set} set is run once, at the end. Pass --final if that's now.")
    rows = rows_for(a.set)
    variants = ["rules", "text", "combined"]
    checker = None
    if a.review:
        from secondlook.agent import Checker
        from secondlook.llm import chat_model

        cm = chat_model()
        if cm is None:
            raise SystemExit("--review needs OPENROUTER_API_KEY or SECONDLOOK_LLM_BASE_URL")
        checker = Checker(cm[0])
        variants.append("review")
    report: dict[str, Any] = {"set": a.set, "n": len(rows), "labels": dict(Counter(r["label"] for r in rows)), "variants": {}}
    md = [f"# Second Look on `{a.set}` ({len(rows)} messages)", ""]
    md.append(
        "| Variant | Ordinary texts warned about | Ordinary called 'scam' | Scam texts warned about | Scam texts called 'scam' | Spam warned about | AUC |"
    )
    md.append("|---|---|---|---|---|---|---|")
    combined: list[dict[str, Any]] = []
    for v in variants:
        res = run_variant(v, rows, checker)
        s = summarize(res)
        report["variants"][v] = s
        if v == "review":
            report["review_status"] = dict(Counter(x["review_status"] for x in res))
            md.append(f"| (second opinion status: {report['review_status']}) | | | | | | |")
        if v == "combined":
            combined = res
            report["flags_by_label"] = flag_table(res)

        def cell(label: str, key: str, s: dict[str, Any] = s) -> str:
            if label not in s:
                return "–"
            x = s[label]
            return f"{x[key]}/{x['n']} ({100 * x[key + '_rate']:.1f}%)"

        md.append(f"| {v} | {cell('ordinary', 'warned')} | {cell('ordinary', 'scam_verdict')} | {cell('scam', 'warned')} | "
                  f"{cell('scam', 'scam_verdict')} | {cell('spam', 'warned')} | {s['auc_suspicious_vs_ordinary'] or '–'} |")  # fmt: skip
    md += ["", "All groups (combined): " + "; ".join(f"{k}: warned {v['warned']}/{v['n']}, called scam {v['scam_verdict']}/{v['n']}"
                                                   for k, v in report["variants"]["combined"].items() if isinstance(v, dict))]  # fmt: skip
    misses = [r for r in combined if r["label"].startswith("scam") and r["verdict"] == "low"]
    alarms = [r for r in combined if r["label"] == "ordinary" and r["verdict"] != "low"]
    report["combined_misses"] = [{"text": r["text"], "kind": r["kind"], "score": round(r["score"], 3)} for r in misses]
    report["combined_false_alarms"] = [{"text": r["text"], "kind": r["kind"], "verdict": r["verdict"], "flags": r["flags"]} for r in alarms]
    md += ["", f"Scam texts the combined check called low risk ({len(misses)}):", ""]
    md += [f"- ({r['kind']}) {r['text'][:160]!r}" for r in misses[:40]]
    md += ["", f"Ordinary texts it warned about ({len(alarms)}):", ""]
    md += [f"- [{r['verdict']}; {', '.join(r['flags']) or 'score'}] {r['text'][:160]!r}" for r in alarms[:40]]
    REPORTS.mkdir(parents=True, exist_ok=True)
    (REPORTS / f"{a.set}.json").write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
    (REPORTS / f"{a.set}.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print("\n".join(md[: 3 + len(variants) + 1]))


if __name__ == "__main__":
    main()
