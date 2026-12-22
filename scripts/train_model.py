"""Train the text model and the combiner on the TRAIN split, pick thresholds on DEV, write src/secondlook/data/model.json.

The test split is never read here.

Target: 1 = smishing or spam, 0 = ham (an ordinary message). Spam (unwanted advertising) counts as positive because the
app's job is to tell people when a text deserves suspicion; the reports also give smishing recall on its own.

Threshold goals, fixed before looking at dev results:
  "Looks like a scam": at most 0.5% of ordinary dev messages
  "Be careful" or worse: at most 3% of ordinary dev messages (the strong-flag floor counts toward this)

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

from secondlook.detector import decide, features_for  # noqa: E402
from secondlook.model import combine, text_logit  # noqa: E402
from secondlook.text import features  # noqa: E402

warnings.filterwarnings("ignore", category=FutureWarning)  # scikit-learn 1.10 renames C to alpha; same model

OUT = ROOT / "src" / "secondlook" / "data" / "model.json"
SCAM_MAX_FP, CAUTION_MAX_FP = 0.005, 0.03
COMBINER_KEYS = ["text", "strong", "medium", "has_link", "names_brand"]


def load(part: str) -> tuple[list[str], np.ndarray, list[str]]:
    rows = list(csv.DictReader((ROOT / "data" / "sms_phishing_5971.csv").open(encoding="utf-8", errors="replace")))
    split = json.loads((ROOT / "data" / "split.json").read_text(encoding="utf-8"))["split"]
    keep = [r for i, r in enumerate(rows) if split[str(i)] == part]
    labels = [r["LABEL"].strip().lower() for r in keep]
    return [r["TEXT"] for r in keep], np.array([lab != "ham" for lab in labels], dtype=int), labels


def vectorizer() -> TfidfVectorizer:
    return TfidfVectorizer(analyzer=features, min_df=2, sublinear_tf=True)


def rule_rows(texts: list[str]) -> list[dict[str, float]]:
    return [features_for(t)[0] for t in texts]


def matrix(rows: list[dict[str, float]], logits: np.ndarray) -> np.ndarray:
    return np.array([[float(z)] + [r[k] for k in COMBINER_KEYS[1:]] for r, z in zip(rows, logits, strict=True)])


def pick(scores: np.ndarray, strong: np.ndarray, y: np.ndarray) -> dict[str, float]:
    """Lowest thresholds that keep false alarms on ordinary messages within the goals."""
    ham = y == 0
    cands = sorted(set(np.round(scores, 4).tolist()) | {1.0001})
    scam = next(t for t in cands if np.mean(scores[ham] >= t) <= SCAM_MAX_FP)
    caution = next(t for t in cands if t <= scam and np.mean([decide(s, g, {"scam": scam, "caution": t}) != "low"
                                                             for s, g in zip(scores[ham], strong[ham], strict=True)]) <= CAUTION_MAX_FP)  # fmt: skip
    return {"scam": float(scam), "caution": float(caution)}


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

    # Out-of-fold text scores, so the combiner learns how much to trust the text model on messages it hasn't seen.
    oof = np.zeros(len(texts))
    for tr, va in cv.split(texts, y):
        v = vectorizer()
        m = LogisticRegression(C=best_c, max_iter=2000).fit(v.fit_transform([texts[i] for i in tr]), y[tr])
        oof[va] = m.decision_function(v.transform([texts[i] for i in va]))
    train_rows = rule_rows(texts)
    comb = LogisticRegression(C=1.0, max_iter=2000).fit(matrix(train_rows, oof), y)

    # Thresholds on dev.
    dtexts, dy, _ = load("dev")
    drows = rule_rows(dtexts)
    dlogit = lr.decision_function(vec.transform(dtexts))
    dscore = comb.predict_proba(matrix(drows, dlogit))[:, 1]
    dstrong = np.array([r["strong"] for r in drows])
    th = pick(dscore, dstrong, dy)
    rscore = np.array([min(1.0, 0.45 * r["strong"] + 0.15 * r["medium"]) for r in drows])
    rth = pick(rscore, dstrong, dy)
    tth = pick(1 / (1 + np.exp(-dlogit)), np.zeros(len(dy)), dy)  # text model alone, for the comparison in eval/

    idf = vec.idf_
    vocab = {t: [round(float(idf[i]), 5), round(float(lr.coef_[0][i]), 5)] for t, i in sorted(vec.vocabulary_.items())}
    model = {
        "about": "Trained by scripts/train_model.py on the train split of Mendeley f45bkkt8pr v1 (CC BY 4.0). "
        "Thresholds picked on the dev split. Target: smishing or spam vs ordinary.",
        "text": {"C": best_c, "intercept": round(float(lr.intercept_[0]), 6), "vocab": vocab},
        "combiner": {
            "intercept": round(float(comb.intercept_[0]), 6),
            "coef": {k: round(float(c), 6) for k, c in zip(COMBINER_KEYS, comb.coef_[0], strict=True)},
        },
        "thresholds": {k: round(v, 4) for k, v in th.items()},
        "rules_thresholds": {k: round(v, 4) for k, v in rth.items()},
        "text_thresholds": {k: round(v, 4) for k, v in tth.items()},
    }
    OUT.write_text(json.dumps(model, separators=(",", ":")) + "\n", encoding="utf-8")

    # The plain-Python runner must reproduce scikit-learn's numbers (up to the rounding in the JSON).
    gap = max(abs(text_logit(t, model) - z) for t, z in zip(dtexts, dlogit, strict=True))
    pgap = max(abs(combine({**r, "text": text_logit(t, model)}, model) - s) for t, r, s in zip(dtexts, drows, dscore, strict=True))
    print(f"plain-Python vs scikit-learn on dev: max text-score gap {gap:.5f}, max probability gap {pgap:.5f}")
    assert gap < 0.01 and pgap < 0.005, "exported model doesn't match"
    print("best C", best_c, "| terms", len(vocab), "| combiner", model["combiner"], "| thresholds", th, "| rules", rth)
    print(f"wrote {OUT.relative_to(ROOT)} ({OUT.stat().st_size // 1024} KB)")


if __name__ == "__main__":
    main()
