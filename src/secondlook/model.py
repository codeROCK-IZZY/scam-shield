"""Run the trained text model and the combiner from a small JSON file, in plain Python.

scripts/train_model.py fits them with scikit-learn and writes data/model.json. The live check only needs a dictionary
lookup and a few sums, so the serverless package stays small and starts fast.
"""

from __future__ import annotations

import json
import math
from collections import Counter
from functools import cache
from importlib import resources
from typing import Any

from secondlook.text import features


@cache
def load() -> dict[str, Any]:
    return dict(json.loads(resources.files("secondlook").joinpath("data/model.json").read_text(encoding="utf-8")))


def text_logit(text: str, m: dict[str, Any] | None = None) -> float:
    """Same maths as scikit-learn's TfidfVectorizer(sublinear_tf=True, norm='l2') + LogisticRegression.decision_function."""
    m = m or load()
    vocab: dict[str, list[float]] = m["text"]["vocab"]
    counts = Counter(t for t in features(text) if t in vocab)
    weights = {t: (1.0 + math.log(c)) * vocab[t][0] for t, c in counts.items()}
    norm = math.sqrt(sum(w * w for w in weights.values()))
    score = float(m["text"]["intercept"])
    if norm:
        score += sum(w * vocab[t][1] for t, w in weights.items()) / norm
    return score


def combine(row: dict[str, float], m: dict[str, Any] | None = None) -> float:
    """Probability that the message is a scam or unwanted spam, from the text score and the red-flag counts."""
    m = m or load()
    z = float(m["combiner"]["intercept"]) + sum(float(c) * row[k] for k, c in m["combiner"]["coef"].items())
    return 1.0 / (1.0 + math.exp(-z))
