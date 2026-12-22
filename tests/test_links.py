from secondlook.links import find_links, registrable


def problems(text: str) -> list[str]:
    return [p for ln in find_links(text) for p in ln.problems]


def test_registrable_domain():
    assert registrable("tools.usps.com") == "usps.com"
    assert registrable("www.bbc.co.uk") == "bbc.co.uk"


def test_official_brand_domain_is_clean():
    links = find_links("Track at https://tools.usps.com/go/TrackConfirmAction?tLabels=1")
    assert links[0].official_for == "USPS" and not links[0].problems


def test_lookalike_brand_domain():
    assert any("isn't one of USPS" in p for p in problems("USPS: pay at usps-redelivery.top/x"))


def test_defanged_and_ip_and_shortener():
    assert find_links("go to hxxps://evil[.]com/a")[0].host == "evil.com"
    assert any("IP address" in p for p in problems("login at http://192.168.10.4/bank"))
    assert any("shortened" in p for p in problems("see bit.ly/3xYz"))


def test_app_file_download():
    assert any("program file" in p for p in problems("update http://mijn.bank-mobiel.com/update.apk"))


def test_missing_space_after_full_stop_is_not_a_link():
    assert find_links("I will be there at the end.So see you") == []
