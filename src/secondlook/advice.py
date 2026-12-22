"""What to do next, in plain words, chosen by what the message asked for. Sources: FTC consumer advice pages."""

from __future__ import annotations

from typing import Any

from secondlook.detector import Result

REPORT = [
    {
        "text": "Forward the text to 7726 (SPAM). Your carrier uses it to block the sender.",
        "url": "https://www.ctia.org/consumer-tips/how-to-report-spam",
    },
    {"text": "Report it to the FTC.", "url": "https://reportfraud.ftc.gov/"},
]

IF_ACTED = {
    "odd_payment": "Paid with a gift card? Call the card's company right away and ask for a refund. Keep the card and receipt.",
    "code_request": "Shared a code? Sign in to that account now, change the password, and turn on two-step sign-in.",
    "credentials": "Entered a password? Change it on the real site, and anywhere else you use it.",
    "personal_info": "Gave your Social Security number? Go to IdentityTheft.gov for a recovery plan and consider a credit freeze.",
    "link": "Entered card details on a link? Call the number on the back of your card and ask for a new card.",
    "money_request": "Sent money? Contact your bank or the payment app right away; some transfers can be stopped if you're quick.",
    "investment": "Sent crypto? Report it at ic3.gov and to the exchange you used. Beware 'recovery' services that promise to get it back.",
}
ACTED_SOURCES = {
    "odd_payment": "https://consumer.ftc.gov/articles/avoiding-and-reporting-gift-card-scams",
    "personal_info": "https://www.identitytheft.gov/",
    "investment": "https://www.ic3.gov/",
}


def advise(r: Result) -> dict[str, Any]:
    ids = {f.id for f in r.flags}
    steps: list[dict[str, str]] = []
    if r.verdict == "low":
        steps.append({"text": "Nothing here matches a typical scam. If you still feel unsure, contact the sender a way you already trust."})
    else:
        if r.links:
            steps.append({"text": "Don't tap the link. If you already did, don't enter anything on the page."})
        steps.append({"text": "Don't reply, even to say STOP. A reply tells the sender your number works."})
        if "code_request" in ids:
            steps.append({"text": "Never pass on a code that was texted to you, to anyone."})
        if {"new_number", "money_request"} & ids:
            steps.append({"text": "Call the person on the number you already have for them before you send anything."})
    for b in r.brands:
        steps.append({"text": f"Check with {b['name']} directly: {b['check']}"})
    if r.verdict != "low":
        steps.extend(REPORT)
    acted: list[dict[str, str]] = []
    keys = [k for k in IF_ACTED if k in ids] + (["link"] if r.links and r.verdict != "low" else [])
    for k in keys:
        item = {"text": IF_ACTED[k]}
        if k in ACTED_SOURCES:
            item["url"] = ACTED_SOURCES[k]
        acted.append(item)
    return {"steps": steps, "if_you_already_acted": acted}
