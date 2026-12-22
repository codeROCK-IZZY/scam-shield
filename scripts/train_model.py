"""Train the text model on the TRAIN split, pick its "agrees" threshold on DEV, write src/secondlook/data/model.json.

The test split is never read here.

Target: 1 = smishing or spam, 0 = ham (an ordinary message). Spam (unwanted advertising) counts as positive because the
app's job is to tell people when a text deserves suspicion; the reports also give smishing on its own.

The text model only ever adds one point next to a red flag (see detector.py). Its "agrees" threshold is fixed by a goal
set before looking at dev results: the text model alone would wrongly flag at most 0.5% of ordinary dev messages.

    pip install -e ".[train]"
    python scripts/train_model.py
"""

from __future__ import annotations

import csv
import json
import sys
import warnings
from pathlib import Path

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score
from sklearn.model_selection import StratifiedKFold, cross_val_predict

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from secondlook.model import text_logit  # noqa: E402
from secondlook.text import features  # noqa: E402

warnings.filterwarnings("ignore", category=FutureWarning)  # scikit-learn 1.10 renames C to alpha; same model

OUT = ROOT / "src" / "secondlook" / "data" / "model.json"
AGREE_MAX_FP = 0.005


def load(part: str) -> tuple[list[str], np.ndarray, list[str]]:
    rows = list(csv.DictReader((ROOT / "data" / "sms_phishing_5971.csv").open(encoding="utf-8", errors="replace")))
    split = json.loads((ROOT / "data" / "split.json").read_text(encoding="utf-8"))["split"]
    keep = [r for i, r in enumerate(rows) if split[str(i)] == part]
    labels = [r["LABEL"].strip().lower() for r in keep]
    return [r["TEXT"] for r in keep], np.array([lab != "ham" for lab in labels], dtype=int), labels


def vectorizer() -> TfidfVectorizer:
    return TfidfVectorizer(analyzer=features, min_df=2, sublinear_tf=True)


def main() -> None:
    texts, y, _ = load("train")
    cv = StratifiedKFold(5, shuffle=True, random_state=2026)

    best_c, best_ap = 1.0, -1.0
    for c in (0.5, 1, 2, 4, 8, 16, 32):
        pipe_scores = []
        for tr, va in cv.split(texts, y):
            vec = vectorizer()
            xtr = vec.fit_transform([texts[i] for i in tr])
            lr = LogisticRegression(C=c, max_iter=2000).fit(xtr, y[tr])
            pipe_scores.append(average_precision_score(y[va], lr.decision_function(vec.transform([texts[i] for i in va]))))
        ap = float(np.mean(pipe_scores))
        print(f"C={c:<4} cv average precision {ap:.4f}")
        if ap > best_ap:
            best_c, best_ap = c, ap

    vec = vectorizer()
    x = vec.fit_transform(texts)
    lr = LogisticRegression(C=best_c, max_iter=2000).fit(x, y)

    # The "agrees" threshold, on dev: the lowest probability at which at most 0.5% of ordinary dev messages score higher.
    dtexts, dy, _ = load("dev")
    dlogit = lr.decision_function(vec.transform(dtexts))
    dprob = 1 / (1 + np.exp(-dlogit))
    ham = np.sort(dprob[dy == 0])
    agree = float(ham[int(np.ceil(len(ham) * (1 - AGREE_MAX_FP)))])
    print(f"agree threshold {agree:.4f}: ordinary dev above it {np.mean(dprob[dy == 0] >= agree):.4f}, suspicious dev above it {np.mean(dprob[dy == 1] >= agree):.4f}")

    idf = vec.idf_
    vocab = {t: [round(float(idf[i]), 5), round(float(lr.coef_[0][i]), 5)] for t, i in sorted(vec.vocabulary_.items())}
    model = {
        "about": "Trained by scripts/train_model.py on the train split of Mendeley f45bkkt8pr v1 (CC BY 4.0). "
        "The agree threshold was picked on the dev split. Target: smishing or spam vs ordinary.",
        "text": {"C": best_c, "intercept": round(float(lr.intercept_[0]), 6), "vocab": vocab},
        "agree_threshold": round(agree, 4),
    }
    OUT.write_text(json.dumps(model, separators=(",", ":")) + "\n", encoding="utf-8")

    # The plain-Python runner must reproduce scikit-learn's numbers (up to the rounding in the JSON).
    gap = max(abs(text_logit(t, model) - z) for t, z in zip(dtexts, dlogit, strict=True))
    print(f"plain-Python vs scikit-learn on dev: max text-score gap {gap:.5f}")
    assert gap < 0.01, "exported model doesn't match"
    print("best C", best_c, "| terms", len(vocab))
    print(f"wrote {OUT.relative_to(ROOT)} ({OUT.stat().st_size // 1024} KB)")


if __name__ == "__main__":
    main()
