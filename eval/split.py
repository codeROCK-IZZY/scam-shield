"""Freeze the train / dev / test split of the SMS phishing dataset, once, before any detection code exists.

Source: Mishra and Soni, "SMS Phishing Dataset for Machine Learning and Pattern Recognition", Mendeley Data v1,
doi:10.17632/f45bkkt8pr.1 (CC BY 4.0). Labels: ham (legitimate), spam (unwanted advertising), smishing (phishing).

Exact duplicate texts are kept together in one split, so a message seen in training never reappears in test.
Split by label, 60 / 20 / 20, seed 2026.

    python eval/split.py
"""

from __future__ import annotations

import csv
import hashlib
import json
import random
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def norm(text: str) -> str:
    return " ".join(text.lower().split())


def main() -> None:
    rows = list(csv.DictReader((ROOT / "data" / "sms_phishing_5971.csv").open(encoding="utf-8", errors="replace")))
    groups: dict[tuple[str, str], list[int]] = defaultdict(list)
    for i, r in enumerate(rows):
        groups[(r["LABEL"].strip().lower(), norm(r["TEXT"]))].append(i)
    by_label: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for key in groups:
        by_label[key[0]].append(key)
    rng = random.Random(2026)
    split: dict[str, str] = {}
    for _label, keys in sorted(by_label.items()):
        keys.sort(key=lambda k: hashlib.sha256(k[1].encode()).hexdigest())
        rng.shuffle(keys)
        n = len(keys)
        for j, k in enumerate(keys):
            part = "train" if j < 0.6 * n else "dev" if j < 0.8 * n else "test"
            for i in groups[k]:
                split[str(i)] = part
    counts: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for i, part in split.items():
        counts[part][rows[int(i)]["LABEL"].strip().lower()] += 1
    out = {"source": "Mendeley f45bkkt8pr v1, CC BY 4.0", "seed": 2026, "rows": len(rows), "split": split,
           "counts": {p: dict(c) for p, c in counts.items()}}  # fmt: skip
    (ROOT / "data" / "split.json").write_text(json.dumps(out, indent=0) + "\n", encoding="utf-8")
    print(json.dumps(out["counts"], indent=1))


if __name__ == "__main__":
    main()
