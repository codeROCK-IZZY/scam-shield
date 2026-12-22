"""Find the links in a message and say what is wrong with each one, without visiting it."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from functools import cache
from importlib import resources
from typing import Any

# Scheme-less links count too ("usps-redelivery.top/abc"), and defanged ones ("hxxps://", "example[.]com").
LINK = re.compile(
    r"(?:(?:https?|hxxps?)://|www\.)[^\s<>\"']+|\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.|\[\.\]))+[a-z]{2,24}\b(?:/[^\s<>\"']*)?",
    re.I,
)
IP_HOST = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at",
              "rb.gy", "t.ly", "tiny.cc", "s.id", "v.gd", "lnkd.in", "qrco.de", "bit.do", "short.gy"}  # fmt: skip
# Top-level domains that carry a large share of reported smishing links (Smishtank 2024, Interisle phishing reports).
RISKY_TLDS = {"top", "xyz", "icu", "cyou", "buzz", "click", "link", "vip", "shop", "info", "live", "life", "online", "site",
              "sbs", "cfd", "lol", "win", "bond", "rest", "work", "support", "help", "cc", "pw", "tk", "ml", "ga", "cf", "gq",
              "cn", "ru", "su", "monster", "beauty", "hair", "skin", "boats", "mom", "today", "xin", "asia"}  # fmt: skip
TWO_PART_SUFFIXES = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "co.nz", "co.in", "com.br", "co.za", "com.mx", "co.jp"}
COMMON_TLDS = {"com", "net", "org", "gov", "us", "co", "io", "me", "ly", "uk", "to"}
NOT_LINKS = {"e.g", "i.e", "a.m", "p.m", "u.s", "st.", "mr.", "dr.", "etc"}


@cache
def brands() -> list[dict[str, Any]]:
    data = json.loads(resources.files("secondlook").joinpath("data/brands.json").read_text(encoding="utf-8"))
    return list(data["brands"])


@dataclass
class Link:
    raw: str
    host: str
    domain: str  # registrable domain, e.g. "usps.com" for "tools.usps.com"
    problems: list[str] = field(default_factory=list)
    official_for: str | None = None  # brand name when the domain really belongs to that brand


def _host(raw: str) -> str:
    s = raw.replace("[.]", ".").replace("(.)", ".")
    s = re.sub(r"^(?:https?|hxxps?)://", "", s, flags=re.I)
    s = s.split("/")[0].split("?")[0].split("#")[0]
    s = s.split("@")[-1].split(":")[0]
    return s.lower().strip(".")


def registrable(host: str) -> str:
    if IP_HOST.match(host):
        return host
    parts = host.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in TWO_PART_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _official(domain: str, host: str) -> str | None:
    for b in brands():
        for d in b["domains"]:
            if d.startswith(".") and host.endswith(d):
                return str(b["name"])
            if domain == d:
                return str(b["name"])
    return None


def find_links(text: str) -> list[Link]:
    out: list[Link] = []
    seen: set[str] = set()
    for m in LINK.finditer(text):
        raw = m.group(0).rstrip(".,;:!?)\"'")
        if raw.lower() in NOT_LINKS or (re.fullmatch(r"[\d.]+", raw) and not IP_HOST.match(_host(raw))):
            continue
        host = _host(raw)
        if "." not in host or host in seen:
            continue
        tld = host.rsplit(".", 1)[-1]
        if not IP_HOST.match(host) and (len(tld) < 2 or tld.isdigit()):
            continue
        if re.fullmatch(r"[a-z]+\.[a-z]+", raw.lower()) and tld not in RISKY_TLDS | COMMON_TLDS:
            continue  # "end.So" (missing space after a full stop) isn't a link
        seen.add(host)
        domain = registrable(host)
        link = Link(raw=raw, host=host, domain=domain)
        link.official_for = _official(domain, host)
        if IP_HOST.match(host):
            link.problems.append("goes to a bare number (IP address) instead of a named website")
        if domain in SHORTENERS:
            link.problems.append(f"is a shortened link ({domain}) that hides where it really goes")
        if tld in RISKY_TLDS and not link.official_for:
            link.problems.append(f"ends in .{tld}, a domain ending often used for throwaway scam sites")
        if host.startswith("xn--") or ".xn--" in host:
            link.problems.append("uses look-alike characters (punycode) in the address")
        if "@" in raw.split("//")[-1].split("/")[0]:
            link.problems.append("hides the real address after an @ sign")
        if not link.official_for:
            named = [b["name"] for b in brands() if b["domains"] and _names_brand(host, b)]
            if named:
                link.problems.append(f"uses the name {named[0]} but isn't one of {named[0]}'s real websites")
        if re.search(r"\.(?:apk|exe|ipa|scr|msi|bat|dmg|xapk)(?:$|[?#])", raw.split("//")[-1], re.I):
            link.problems.append("downloads an app or program file, which can take over your phone")
        if re.fullmatch(r"[\d-]{6,}", domain.split(".")[0]):
            link.problems.append("uses a website name made only of numbers")
        if host.count(".") >= 3 and not link.official_for:
            link.problems.append("has an unusually long chain of sub-addresses")
        out.append(link)
    return out


def _names_brand(host: str, brand: dict[str, Any]) -> bool:
    flat = re.sub(r"[^a-z0-9]", "", host)
    for w in brand["words"]:
        token = re.sub(r"[^a-z0-9]", "", w.lower())
        if len(token) >= 4 and token in flat:
            return True
    return False
