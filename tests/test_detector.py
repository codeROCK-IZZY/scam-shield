from secondlook.detector import check, decide
from secondlook.model import load, text_logit


def test_points_to_verdict():
    assert decide(0) == "low" and decide(2) == "caution" and decide(3) == "scam"


def test_no_warning_without_a_reason():
    # Spammy words the text model likes, but no red flag: the wording alone never warns.
    text = "Txt MOBILE for the latest ringtones service, customer"
    r = check(text)
    assert r.parts["text_prob"] >= load()["agree_threshold"]  # the text model alone would have warned
    assert not r.flags and r.verdict == "low"


def test_every_warning_quotes_the_message():
    text = "USPS: Your package is on hold. Pay a $1.99 redelivery fee at usps-help.top/pay within 12 hours"
    r = check(text)
    assert r.verdict == "scam"
    for f in r.flags:
        if f.id == "wording":  # corroboration only: names its words, highlights nothing
            assert f.start == -1 and not f.quote
            continue
        assert f.quote and f.quote.lower() in text.lower()


def test_weak_signs_alone_do_not_warn():
    assert check("call me asap, urgent").verdict == "low"


def test_wording_point_only_next_to_a_sign():
    r = check("Your package could not be delivered. Call now to claim your free prize reward!")
    assert r.verdict == "scam"
    plain = check("ok see you at 6 then, bring the charger")
    assert plain.verdict == "low" and not plain.flags


def test_text_model_is_deterministic_and_bounded():
    m = load()
    assert abs(text_logit("hello there", m) - text_logit("hello there", m)) < 1e-12
    assert 0 < m["agree_threshold"] < 1


def test_brands_named_get_a_way_to_check():
    r = check("Wells Fargo: unusual activity on your card. Verify at wf-secure-login.com")
    assert any(b["name"] == "Wells Fargo" for b in r.brands)
    assert any(f.id == "link_strong" for f in r.flags)


def test_ups_word_case():
    assert not check("life has its ups and downs").brands
