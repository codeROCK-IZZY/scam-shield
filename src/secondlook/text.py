"""Text helpers shared by training and the live check, so both see a message the same way."""

from __future__ import annotations

import re
from itertools import pairwise

URL = re.compile(
    r"(?:(?:https?|hxxps?)://|www\.)\S+|\b[a-z0-9-]+(?:\.|\[\.\])(?:com|net|org|co|uk|us|info|top|xyz|ly|me|io|gov|biz|click|link|shop|vip|icu|cn|ru|in)\b\S*",
    re.I,
)
EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")
PHONE = re.compile(r"(?<![\w$£€])(?:\+?\d{1,3}[\s.-]?)?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}\b|(?<![\w$£€])(?:\+?\d[\s().-]?){7,15}\d\b")
MONEY = re.compile(
    r"(?:[$£€�]|\brs\.?\s?|\binr\s?|\busd\s?)\s?\d[\d,]*(?:\.\d+)?|\b\d[\d,]*(?:\.\d+)?\s?(?:dollars|pounds|usd|gbp)\b", re.I
)
NUMBER = re.compile(r"\d+")
TOKEN = re.compile(r"[a-z][a-z']*[a-z]|[a-z]|!")


def mask(text: str) -> str:
    """Hide phone numbers and email addresses before a message leaves this program (for the optional model review)."""
    return PHONE.sub("[phone]", EMAIL.sub("[email]", text))


def tokens(text: str) -> list[str]:
    """Words only. Links, emails, amounts, phone numbers and other digits are dropped: in the 2010s training texts their
    mere presence meant spam, but today's ordinary texts (codes, reminders, bank alerts) are full of them. Links get their
    own explicit check in links.py instead."""
    s = text.lower()
    for pat in (URL, EMAIL, MONEY, PHONE, NUMBER):
        s = pat.sub(" ", s)
    return TOKEN.findall(s)


def features(text: str) -> list[str]:
    """Words and word pairs. Training (scikit-learn) and the live check (pure Python) both call this."""
    t = tokens(text)
    return t + [f"{a} {b}" for a, b in pairwise(t)]
