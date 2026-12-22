import json

from secondlook.agent import Checker, verified_signs


class Reply:
    def __init__(self, content: str) -> None:
        self.content = content


class FakeModel:
    def __init__(self, payload: dict) -> None:
        self.payload, self.seen = payload, []

    def invoke(self, messages):
        self.seen.append(messages[-1][1])
        return Reply("Sure:\n" + json.dumps(self.payload))


class BrokenModel:
    def invoke(self, messages):
        raise TimeoutError("busy")


def test_quotes_must_be_in_the_message():
    signs, verdict = verified_signs(
        json.dumps({"signs": [{"sign": "real", "quote": "gift cards"}, {"sign": "made up", "quote": "wire it today"}], "verdict": "scam"}),
        "Please buy gift cards for me",
    )
    assert [s["sign"] for s in signs] == ["real"] and verdict == "scam"


def test_review_can_raise_but_needs_a_verified_quote():
    text = "Can you do me a quick favor before my meeting? I need it done soon"
    model = FakeModel({"signs": [{"sign": "Boss asks for a favor", "quote": "do me a quick favor"}], "verdict": "scam"})
    out = Checker(model).run(text)
    assert out["verdict"] == "caution" and out["review"]["raised"]
    assert any(f["id"] == "model_noticed" and f["quote"] == "do me a quick favor" for f in out["flags"])

    liar = FakeModel({"signs": [{"sign": "x", "quote": "send bitcoin now"}], "verdict": "scam"})
    out = Checker(liar).run(text)
    assert out["verdict"] == "low" and not out["review"]["raised"]


def test_review_never_lowers():
    text = "USPS: pay the $1.99 redelivery fee at usps-help.top/pay within 12 hours or your package is returned"
    base = Checker(None).run(text)["verdict"]
    out = Checker(FakeModel({"signs": [], "verdict": "ordinary"})).run(text)
    assert out["verdict"] == base


def test_phone_numbers_and_emails_are_hidden_from_the_model():
    model = FakeModel({"signs": [], "verdict": "ordinary"})
    Checker(model).run("call me at +1 (555) 013-7788 or write to jo.doe@example.com about the shed")
    assert "555" not in model.seen[0] and "jo.doe" not in model.seen[0]


def test_busy_model_does_not_break_the_check():
    out = Checker(BrokenModel()).run("hi how are you")
    assert out["review"]["status"] == "unavailable" and out["verdict"] == "low"


def test_no_model_means_review_off():
    assert Checker(None).run("hello")["review"]["status"] == "off"
