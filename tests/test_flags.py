import pytest

from secondlook.flags import find


def ids(text: str) -> set[str]:
    return {f.id for f in find(text)}


@pytest.mark.parametrize(
    "text,flag",
    [
        ("Please send me the code you just got", "code_request"),
        ("I accidentally sent my verification code to your number", "code_request"),
        ("Pay the fee with Google Play gift cards", "odd_payment"),
        ("Verify your account details here", "credentials"),
        ("Congratulations, you have won a $1000 prize", "prize"),
        ("You have an unpaid toll of $4.15", "toll"),
        ("Your package could not be delivered due to an incomplete address", "delivery_problem"),
        ("Part-time remote job, contact HR", "job"),
        ("Add me on Telegram for details", "other_app"),
        ("Mom, I lost my phone, this is my new number", "new_number"),
        ("Pay the $1.99 redelivery fee", "fee"),
        ("Your account will be suspended", "threat"),
        ("Reply with your full name and home address", "personal_info"),
        ("You have 1 new voicemail. Please call 0871 000 0000", "waiting_message"),
        ("Dear customer, your card", "generic_greeting"),
    ],
)
def test_rule_fires(text, flag):
    assert flag in ids(text)


def test_quote_is_exact_text():
    f = next(x for x in find("Hi. Your Account Will Be SUSPENDED today") if x.id == "threat")
    assert "Account Will Be SUSPENDED" in f.quote
    assert "Hi. Your Account Will Be SUSPENDED today"[f.start : f.end] == f.quote


@pytest.mark.parametrize(
    "text",
    [
        "Your Microsoft verification code is 482913. Don't share this code with anyone.",
        "Use 3381 to verify your phone number on WhatsApp. Don't share it.",
        "If you didn't sign in, go to Settings and change your password.",
        "Running 10 min late, traffic is awful",
    ],
)
def test_ordinary_messages_have_no_real_flags(text):
    assert not [f for f in find(text) if f.tier != "weak"]


def test_urgency_is_weak():
    assert {f.tier for f in find("Sorry, I'll call later, urgent work")} == {"weak"}


def test_wont_is_not_won():
    assert "prize" not in ids("Lol, u won't buy stuff")
