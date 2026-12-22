"""Text helpers shared by training and the live check, so both see a message the same way."""

from __future__ import annotations

import re

URL = re.compile(r"(?:(?:https?|hxxps?)://|www\.)\S+|\b[a-z0-9-]+(?:\.|\[\.\])(?:com|net|org|co|uk|us|info|top|xyz|ly|me|io|gov|biz|click|link|shop|vip|icu|cn|ru|in)\b\S*", re.I)
EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")
PHONE = re.compile(r"(?<![\w$£€])(?:\+?\d[\s().-]?){7,15}\d\b")
MONEY = re.compile(r"(?:[$£€�]|\brs\.?\s?|\binr\s?|\busd\s?)\s?\d[\d,]*(?:\.\d+)?|\b\d[\d,]*(?:\.\d+)?\s?(?:dollars|pounds|usd|gbp)\b", re.I)
SHORTCODE = re.compile(r"\b\d{4,6}\b")
NUMBER = re.compile(r"\d+")
TOKEN = re.compile(r"x[a-z]+x|[a-z][a-z']*[a-z]|[a-z]|!")


def mask(text: str) -> str:
    """Hide phone numbers and email addresses before a message leaves this program (for the optional model review)."""
    return PHONE.sub("[phone]", EMAIL.sub("[email]", text))


def tokens(text: str) -> list[str]:
    s = text.lower()
    s = URL.sub(" xurlx ", s)
    s = EMAIL.sub(" xemailx ", s)
    s = MONEY.sub(" xmoneyx ", s)
    s = PHONE.sub(" xphonex ", s)
    s = SHORTCODE.sub(" xshortx ", s)
    s = NUMBER.sub(" xnumx ", s)
    return TOKEN.findall(s)


def features(text: str) -> list[str]:
    """Words and word pairs. Training (scikit-learn) and the live check (pure Python) both call this."""
    t = tokens(text)
    return t + [f"{a} {b}" for a, b in zip(t, t[1:], strict=False)]
