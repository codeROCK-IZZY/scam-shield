"""Red flags: the warning signs the FTC, FBI and phone carriers tell people to look for, each tied to the exact words.

Every flag that fires quotes the part of the message that triggered it, so a person can see why. The patterns come from
public guidance on how text scams work (FTC consumer alerts, FBI IC3 public service announcements, the CTIA 7726
program), not from the training data, so they also cover scam types the older training messages don't contain
(toll and parcel texts, job scams, "wrong number" openers).

Tiers: "strong" signs rarely appear in an honest text (a request for a security code, gift-card payment, a link that
pretends to be a brand). "Medium" signs are common in scams but also turn up in ordinary messages (a delivery problem,
a threat). "Weak" signs (urgency) are everyday words between friends too ("urgent work"), so they add weight next to
another sign but never cause a warning alone.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal

Tier = Literal["strong", "medium", "weak"]

NEGATION = re.compile(r"\b(?:not|never|don'?t|do not|won'?t|will not|no one|nobody|n't)\b[^.!?\n]{0,30}$", re.I)


@dataclass(frozen=True)
class Rule:
    id: str
    tier: Tier
    title: str
    why: str
    patterns: tuple[str, ...]
    negatable: bool = False  # skip a match preceded by "never" / "don't" ("Never share this code")


@dataclass
class Flag:
    id: str
    tier: Tier
    title: str
    why: str
    quote: str
    start: int
    end: int


RULES: tuple[Rule, ...] = (
    Rule(
        "code_request",
        "strong",
        "Asks you to share a security code",
        "Codes texted to you are keys to your accounts. No real company or friend needs you to pass one on.",
        (
            r"\b(?:send|forward|share|give|tell|text|read|reply with)\b[^.!?\n]{0,30}\b(?:code|otp|pin|passcode)\b",
            r"\bcode\b[^.!?\n]{0,50}\b(?:by mistake|accidentally|to the wrong)\b",
            r"\b(?:by mistake|accidentally|mistakenly|wrongly)\b[^.!?\n]{0,40}\bcode\b",
        ),
        negatable=True,
    ),
    Rule(
        "odd_payment",
        "strong",
        "Wants payment by gift card, crypto or wire",
        "Scammers ask for payment that is fast and can't be reversed. Real agencies and companies don't take gift cards.",
        (
            r"\b(?:gift ?cards?|itunes cards?|google play cards?|apple cards?|steam cards?|e-?gift)\b",
            r"\b(?:bitcoin|btc|crypto(?:currency)?|usdt|tether|ethereum|bitcoin atm)\b",
            r"\b(?:wire transfer|western union|moneygram)\b",
        ),
    ),
    Rule(
        "credentials",
        "strong",
        "Asks you to verify or update your account",
        "Real companies don't text you a link to confirm your identity or card. That is how logins and card numbers get stolen.",
        (
            r"\b(?:verify|confirm|update|validate|re-?activate|unlock|restore|re-?enter)\b[^.!?\n]{0,25}"
            r"\b(?:account|identity|details|information|info|card|payment|billing|bank|profile|credentials)\b",
            r"\bkyc\b",
        ),
        negatable=True,
    ),
    Rule(
        "prize",
        "strong",
        "Says you won something",
        "You can't win a contest you didn't enter. 'Claim your prize' messages lead to fees or stolen details.",
        (
            r"\b(?:you|u)(?:'ve| have| r| are)? (?:been )?(?:won|selected|chosen)\b(?!')",
            r"\b(?:winner|prize|lottery|jackpot|sweepstakes|lucky day)\b",
            r"\bclaim (?:your |the |a )?(?:prize|reward|gift|cash|money|bonus)\b",
        ),
    ),
    Rule(
        "investment",
        "strong",
        "Brings up investing or guaranteed returns",
        "Guaranteed profit is the core promise of investment and crypto scams.",
        (
            r"\bguaranteed (?:return|profit|income|earnings)s?\b",
            r"\bdouble your (?:money|investment|crypto)\b",
            r"\binvestment (?:opportunity|plan|platform)\b",
            r"\b(?:trading|mining) platform\b",
        ),
    ),
    Rule(
        "new_number",
        "medium",
        "Says it's from someone on a new number",
        "'Hi Mom, I lost my phone, this is my new number' is a common opener before an urgent request for money.",
        (
            r"\b(?:this is my new number|my new number|(?:got|have) a new (?:number|phone)|lost my phone|broke my phone|"
            r"phone (?:is |got )?(?:broken|smashed|lost|stolen))\b",
        ),
    ),
    Rule(
        "money_request",
        "medium",
        "Asks you to send money",
        "A sudden request to send money, especially to someone you can't call back on their usual number, is a warning sign.",
        (
            r"\b(?:send|transfer|wire|lend)\b[^.!?\n]{0,25}\b(?:money|cash|funds|payment|\$\s?\d+)\b",
            r"\b(?:pay|paying)\b[^.!?\n]{0,25}\b(?:fee|fine|charge|duty|customs)\b",
        ),
        negatable=True,
    ),
    Rule(
        "fee",
        "medium",
        "Asks for a small fee to release something",
        "A small 'redelivery', 'customs' or 'processing' fee is how fake parcel and prize texts collect card numbers.",
        (
            r"\b(?:small|processing|release|customs|redelivery|re-delivery|handling|unlock|activation|clearance|admin) "
            r"(?:fee|charge|payment|cost)s?\b",
        ),
    ),
    Rule(
        "delivery_problem",
        "medium",
        "Claims a problem with a delivery",
        "Fake parcel texts say a package is held or the address is wrong, then link to a site that takes card details.",
        (
            r"\b(?:package|parcel|shipment|delivery|item|order)\b[^.!?\n]{0,60}\b(?:could not|couldn't|cannot|unable|failed|"
            r"held|on hold|suspended|returned to|undeliverable|incomplete|invalid|insufficient|missing)\b",
            r"\b(?:re-?deliver\w*|reschedule (?:your |the )?delivery|update (?:your |the )?(?:delivery |shipping )?address)\b",
        ),
    ),
    Rule(
        "toll",
        "medium",
        "Claims you owe an unpaid toll",
        "Unpaid-toll texts have been one of the most reported scams since 2024 (FBI IC3 public service announcement, April 2024).",
        (
            r"\b(?:unpaid|outstanding|overdue|pending|owed?)\b[^.!?\n]{0,30}\btolls?\b",
            r"\btolls?\b[^.!?\n]{0,30}\b(?:balance|due|unpaid|outstanding|invoice|violation|charges?|fees?)\b",
        ),
    ),
    Rule(
        "urgency",
        "weak",
        "Pushes you to act fast",
        "Scams rush you so you don't stop to check. A real deadline is rarely a few hours away.",
        (
            r"\b(?:urgent(?:ly)?|immediately|right away|act now|asap|final (?:notice|warning|reminder)|"
            r"last (?:chance|warning|notice)|expires? (?:today|soon|tonight)|today only|limited time)\b",
            r"\bwithin (?:\d+|one|two|twelve|twenty-four) ?(?:hours?|hrs?|days?|minutes?|mins?)\b",
            r"\bvalid (?:for )?(?:\d+|twelve|twenty-four) ?(?:hours?|hrs?)\b",
            r"\bbefore it'?s too late\b",
            r"\b(?:call|reply|act|click|respond|apply|claim|text|dial|tap) (?:now|today)\b",
        ),
    ),
    Rule(
        "threat",
        "medium",
        "Threatens a penalty or a closed account",
        "Threats of arrest, fines, late fees or a suspended account are meant to scare you into acting.",
        (
            r"\b(?:account|card|service|licen[cs]e|number|sim|benefits?|registration|access)\b[^.!?\n]{0,40}"
            r"\b(?:suspend\w*|locked|de-?activat\w+|disabled|frozen|blocked|restricted|terminated|on hold)\b",
            r"\b(?:suspend\w*|lock|deactivat\w+|freeze|block|restrict|terminate)\b[^.!?\n]{0,25}"
            r"\b(?:your )?(?:account|card|service|licen[cs]e|number)\b",
            r"\b(?:legal action|arrest(?:ed)?|warrant|lawsuit|prosecut\w+|penalt(?:y|ies)|late fees?|fines|fined|"
            r"a fine of|collections agency)\b",
        ),
    ),
    Rule(
        "alert",
        "medium",
        "Warns of suspicious activity",
        "Fake fraud alerts get people to 'confirm' a charge, then a fake bank agent calls to 'help'.",
        (
            r"\b(?:unusual|suspicious|unauthori[sz]ed|fraudulent|irregular)\b[^.!?\n]{0,20}"
            r"\b(?:activity|charges?|transactions?|log-?ins?|sign-?ins?|purchases?|access)\b",
        ),
    ),
    Rule(
        "refund",
        "medium",
        "Offers a refund or government money",
        "Tax refund, stimulus and benefit texts are a common lure. The IRS and Social Security don't start contact by text.",
        (
            r"\b(?:tax refund|stimulus|rebate|refund (?:is )?(?:pending|ready|available|approved|due))\b",
            r"\b(?:unclaimed|eligible for (?:a )?(?:refund|payment|grant|relief))\b",
        ),
    ),
    Rule(
        "job",
        "medium",
        "Offers easy work or high pay",
        "Text job offers with high pay for simple online tasks are task scams; they end with you paying in.",
        (
            r"\b(?:work[- ]from[- ]home|part[- ]?time (?:job|position|work|role|opportunity)|remote (?:job|position|role|work)|"
            r"job offer|we are hiring|now hiring|recruiter|hr department|flexible hours)\b",
            r"\b(?:earn|make|income of|salary of|pay(?:s)? up to)\b[^.!?\n]{0,15}(?:[$£€]\s?\d[\d,]*)[^.!?\n]{0,25}"
            r"\b(?:day|daily|week|weekly|hour|hourly)\b",
        ),
    ),
    Rule(
        "other_app",
        "medium",
        "Wants to move the chat to another app",
        "Scammers move people to WhatsApp, Telegram or Signal where their accounts are harder to block and trace.",
        (
            r"\b(?:contact|message|text|chat|add|reach|talk|join|write|dm|msg|call)\b[^.!?\n]{0,25}"
            r"\b(?:whatsapp|telegram|wechat|kakaotalk|signal app)\b",
            r"\b(?:whatsapp|telegram|wechat)\s*(?:me|us|:|\+?\d)",
        ),
    ),
    Rule(
        "wrong_number",
        "medium",
        "Opens like a 'wrong number' text",
        "A friendly text 'to the wrong person' is how romance and crypto investment scams often begin.",
        (
            r"^\s*(?:hi|hello|hey)\b[^.!?\n]{0,25}\b(?:is this|are you|this is)\b[^.!?\n]{0,20}\?",
            r"\b(?:wrong number|texted the wrong|sorry,? who is this)\b",
        ),
    ),
    Rule(
        "premium_number",
        "medium",
        "Uses a premium-rate number",
        "Prize texts ask you to call or text a premium number that charges by the minute or message.",
        (
            r"\b09\d{8,9}\b",
            r"\b08[47]\d{8,9}\b",
            r"\b\d{2,3}p\b",
            r"\b(?:per|/) ?(?:min|msg|minute|message)\b",
            r"\b(?:call|text|txt|send)\b[^.!?\n]{0,15}\b(?!stop\b)\w+\b to \d{5}\b",
        ),
    ),
    Rule(
        "personal_info",
        "medium",
        "Asks for personal details",
        "Social Security numbers, PINs, passwords, card numbers and your home address should never be sent by text.",
        (
            r"\b(?:social security number|ssn|cvv|cvc|routing number|mother'?s maiden)\b",
            r"\b(?:send|provide|enter|confirm|verify|share|give|reply with|submit|need|text us|tell us)\b[^.!?\n]{0,30}"
            r"\b(?:password|passcode|pin|card number|account number|bank details|login|date of birth|full name|"
            r"name (?:and|,|&)? ?(?:phone|address)|home address|address)\b",
        ),
        negatable=True,
    ),
    Rule(
        "free_offer",
        "medium",
        "Offers something free",
        "Free gifts, phones, trips and vouchers you never asked for are a classic lure.",
        (
            r"\b(?:free (?:gift|entry|msg|message|delivery|phone|mobile|camera|video|minutes|mins|texts?|tickets?|trip|holiday|"
            r"vacation|cruise|iphone|giveaway|voucher|gift card|games)|completely free|absolutely free|100% free)\b",
            r"\bdear voucher ?holder\b",
        ),
    ),
    Rule(
        "waiting_message",
        "medium",
        "Says a message is waiting for you",
        "'You have a new voicemail, call or tap to hear it' is used to get calls to premium numbers or clicks on bad links.",
        (
            r"\byou have (?:a|an|one|\d+) (?:new |unread |important )?(?:voicemail|voice message|message|parcel|package|notification)s?\b",
            r"\b(?:missed call alert|important (?:customer service )?announcement)\b",
        ),
    ),
    Rule(
        "generic_greeting",
        "medium",
        "Uses a generic greeting",
        "Your bank and real services usually use your name. 'Dear customer' is typical of mass scam texts.",
        (r"\bdear (?:customer|user|client|member|valued|sir/madam|sir or madam|account ?holder|subscriber|winner|beneficiary)\b",),
    ),
    Rule(
        "money_offer",
        "medium",
        "Says you qualify for money",
        "Messages saying you qualify for compensation, a grant or a settlement are a common way to collect personal details.",
        (
            r"\b(?:qualify (?:here|now|today)|you (?:qualify|are eligible|have been approved) for|compensation (?:of|up to)|"
            r"(?:grant|settlement) of)\b",
        ),
    ),
    Rule(
        "loan",
        "medium",
        "Offers a loan or debt relief",
        "Unrequested loan approvals and debt relief offers lead to upfront fees and stolen personal details.",
        (
            r"\b(?:pre-?approved|loan (?:approved|offer|is ready)|debt (?:relief|forgiveness|consolidation)|"
            r"student loan forgiveness|credit (?:repair|score boost))\b",
        ),
    ),
)


def find(text: str) -> list[Flag]:
    out: list[Flag] = []
    for rule in RULES:
        for pat in rule.patterns:
            hit = None
            for m in re.finditer(pat, text, re.I | re.M):
                if rule.negatable and NEGATION.search(text[max(0, m.start() - 40) : m.start()]):
                    continue
                hit = m
                break
            if hit:
                out.append(Flag(rule.id, rule.tier, rule.title, rule.why, hit.group(0), hit.start(), hit.end()))
                break
    return out
