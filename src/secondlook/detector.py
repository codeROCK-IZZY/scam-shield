"""Check one message: links, red flags, the text model, then a verdict with reasons and next steps.

Verdicts:
  scam     "Looks like a scam"   high combined score
  caution  "Be careful"          medium score, or any strong red flag (never 'low risk' while a strong sign is showing)
  low      "Low risk"            nothing that looks like a typical scam; minor notes are still listed
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Any, Literal

from secondlook import flags as flag_rules
from secondlook.flags import Flag
from secondlook.links import Link, brands, find_links
from secondlook.model import combine, load, text_logit

Verdict = Literal["scam", "caution", "low"]
HEADLINES = {"scam": "Looks like a scam", "caution": "Be careful", "low": "Low risk"}
STRONG_LINK = ("isn't one of", "bare number", "punycode", "after an @", "doesn't go to")


@dataclass
class Result:
    verdict: Verdict
    headline: str
    score: float  # 0-1, combined
    flags: list[Flag]
    links: list[Link]
    brands: list[dict[str, str]]  # organizations the message names, with how to check with them directly
    parts: dict[str, float] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["score"] = round(self.score, 3)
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
    """Everything except the text model: used both live and in training (so both see identical inputs)."""
    links = find_links(text)
    named = named_brands(text)
    found = flag_rules.find(text) + link_flags(text, links, named)
    row = {
        "strong": float(min(3, sum(f.tier == "strong" for f in found))),
        "medium": float(min(4, sum(f.tier == "medium" for f in found))),
        "has_link": 1.0 if links else 0.0,
        "names_brand": 1.0 if named else 0.0,
    }
    return row, found, links, named


def decide(score: float, strong: float, thresholds: dict[str, float]) -> Verdict:
    if score >= thresholds["scam"]:
        return "scam"
    if score >= thresholds["caution"] or strong > 0:
        return "caution"
    return "low"


def check(text: str, use_model: bool = True) -> Result:
    m = load()
    row, found, links, named = features_for(text)
    row["text"] = text_logit(text, m) if use_model else 0.0
    if use_model:
        score = combine(row, m)
        th = m["thresholds"]
    else:  # rules only (an evaluation variant): the flag counts alone
        score = min(1.0, 0.45 * row["strong"] + 0.15 * row["medium"])
        th = m["rules_thresholds"]
    verdict = decide(score, row["strong"], th)
    found.sort(key=lambda f: (f.tier != "strong", f.start))
    return Result(
        verdict=verdict,
        headline=HEADLINES[verdict],
        score=score,
        flags=found,
        links=links,
        brands=[{"name": b["name"], "check": b["check"]} for b in named],
        parts=row,
    )
