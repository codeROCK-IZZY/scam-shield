"""Run the trained text model from a small JSON file, in plain Python.

scripts/train_model.py fits it with scikit-learn and writes data/model.json. The live check only needs a dictionary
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

FILLER = set(
    "a an the to of in on at for from by with and or but is are was be been am you your u ur we us our i me my it its this that "
    "these those have has had do does did can will would could should please now just get got all any no not out up so if as "
    "here there what when who how hi hello hey dear".split()
)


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


def strongest_words(text: str, m: dict[str, Any] | None = None, k: int = 3) -> list[str]:
    """The message's own words that pushed the text score up most, so the wording sign can quote its reason."""
    m = m or load()
    vocab: dict[str, list[float]] = m["text"]["vocab"]
    terms = sorted({t for t in features(text) if t in vocab and vocab[t][1] > 0}, key=lambda t: -vocab[t][0] * vocab[t][1])
    # Quote words that mean something: "your" or "to" may weigh a lot but explain nothing to a reader.
    telling = [t for t in terms if not all(w in FILLER or len(w) < 3 for w in t.split())]
    return telling[:k]
