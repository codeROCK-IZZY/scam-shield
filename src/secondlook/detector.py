"""Check one message: links, red flags, the text model, then a verdict with reasons and next steps.

Verdicts come from counting warning signs, each quoted from the message:
  strong sign (a request for a code, gift-card payment, a link pretending to be a brand) = 2 points
  medium sign (a delivery problem, a threat)                                             = 1 point
  weak sign (urgency): 1 point, but only counts next to a strong or medium sign
  the trained text model agreeing that the wording looks like scam/spam texts           = 1 point, only alongside a sign

  3+ points  "Looks like a scam"
  1-2 points "Be careful"
  0 points   "Low risk"

No warning without a reason. The text model never warns on its own: it learned from 2010s texts, where any number or
link meant spam, and left alone it flags many ordinary modern texts (codes, reminders, bank alerts). See README.md.
"""

from __future__ import annotations

import math
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Literal

from secondlook import flags as flag_rules
from secondlook.flags import Flag
from secondlook.links import Link, brands, find_links
from secondlook.model import load, strongest_words, text_logit

Verdict = Literal["scam", "caution", "low"]
HEADLINES = {"scam": "Looks like a scam", "caution": "Be careful", "low": "Low risk"}
STRONG_LINK = ("isn't one of", "bare number", "punycode", "after an @", "doesn't go to", "program file")


@dataclass
class Result:
    verdict: Verdict
    headline: str
    points: int  # strong sign = 2, medium sign = 1, wording agreement = 1
    score: float  # points plus the text model's probability: only for ranking in the evaluation
    flags: list[Flag]
    links: list[Link]
    brands: list[dict[str, str]]  # organizations the message names, with how to check with them directly
    parts: dict[str, float] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["score"] = round(self.score, 4)
        d["parts"] = {k: round(v, 3) for k, v in self.parts.items()}
        return d


def named_brands(text: str) -> list[dict[str, Any]]:
    out = []
    for b in brands():
        for w in b["words"]:
            short = len(w) <= 4 and w.isalpha()
            pat = r"\b" + re.escape(w.upper() if short else w) + r"\b"
            if re.search(pat, text, 0 if short else re.I):  # "UPS" yes, "ups and downs" no
                out.append(b)
                break
    # A specific brand (USPS) makes the generic one (Toll agency) redundant.
    return [b for b in out if b["domains"] or not any(o["domains"] and o is not b for o in out)]


def link_flags(text: str, links: list[Link], named: list[dict[str, Any]]) -> list[Flag]:
    with_sites = [b for b in named if b["domains"]]
    out: list[Flag] = []
    for ln in links:
        if with_sites and not ln.official_for and not any("isn't one of" in p for p in ln.problems):
            names = " or ".join(b["name"] for b in with_sites[:2])
            ln.problems.append(f"doesn't go to a {names} website, though the message names {names}")
        if not ln.problems:
            continue
        start = text.find(ln.raw)
        strong = any(s in p for p in ln.problems for s in STRONG_LINK)
        out.append(
            Flag(
                "link_strong" if strong else "link_odd",
                "strong" if strong else "medium",
                "The link isn't what it claims" if strong else "The link looks unusual",
                "This link " + "; it ".join(ln.problems) + ".",
                ln.raw,
                max(start, 0),
                max(start, 0) + len(ln.raw),
            )
        )
    return out


def features_for(text: str) -> tuple[dict[str, float], list[Flag], list[Link], list[dict[str, Any]]]:
    """Everything except the text model."""
    links = find_links(text)
    named = named_brands(text)
    found = flag_rules.find(text) + link_flags(text, links, named)
    row = {t: float(sum(f.tier == t for f in found)) for t in ("strong", "medium", "weak")}
    return row, found, links, named


def wording_flag(text: str) -> Flag:
    """Corroboration from the text model. It has no single phrase to point at, so it names its strongest words instead of
    highlighting one; the warning itself always rests on the quoted signs."""
    words = [w for w in strongest_words(text, k=6) if len(w) >= 4][:3]
    listed = ", ".join(f"'{w}'" for w in words)
    return Flag("wording", "medium", "Worded like known scam texts",
                "Besides the signs above, the overall wording is close to scam and spam texts the model learned from"
                + (f" (strongest words: {listed})." if words else "."), "", -1, -1)  # fmt: skip


def decide(points: int) -> Verdict:
    return "scam" if points >= 3 else "caution" if points >= 1 else "low"


def check(text: str, use_model: bool = True) -> Result:
    m = load()
    row, found, links, named = features_for(text)
    real = row["strong"] + row["medium"] > 0
    points = int(2 * row["strong"] + row["medium"] + row["weak"]) if real else 0
    prob = 0.0
    if use_model:
        prob = 1.0 / (1.0 + math.exp(-text_logit(text, m)))
        row["text_prob"] = prob
        if real and prob >= m["agree_threshold"]:
            found.append(wording_flag(text))
            points += 1
    order = {"strong": 0, "medium": 1, "weak": 2}
    found.sort(key=lambda f: (order[f.tier], f.start if f.start >= 0 else 10**6))
    verdict = decide(points)
    return Result(
        verdict=verdict,
        headline=HEADLINES[verdict],
        points=points,
        score=points + prob,
        flags=found,
        links=links,
        brands=[{"name": b["name"], "check": b["check"]} for b in named],
        parts=row,
    )
