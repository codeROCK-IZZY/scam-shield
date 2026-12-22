from fastapi.testclient import TestClient

from secondlook.api import create_app

H = {"x-secondlook": "1"}


def client(**env):
    return TestClient(create_app(model=None))


def test_health_and_examples():
    c = client()
    assert c.get("/api/health").json() == {"ok": True, "second_opinion": None}
    assert len(c.get("/api/examples").json()) >= 5


def test_post_needs_header():
    assert client().post("/api/check", json={"text": "hello there"}).status_code == 403


def test_validation():
    c = client()
    assert c.post("/api/check", json={"text": "x"}, headers=H).status_code == 422
    assert c.post("/api/check", json={"text": "x" * 2001}, headers=H).status_code == 422


def test_check_shape_and_security_headers():
    r = client().post("/api/check", json={"text": "E-ZPass: unpaid toll of $6.99, pay at ezpass-pay.top/x within 12 hours"}, headers=H)
    body = r.json()
    assert r.status_code == 200 and body["verdict"] == "scam"
    assert body["advice"]["steps"] and body["flags"][0]["quote"]
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"] and r.headers["cache-control"] == "no-store"


def test_rate_limit(monkeypatch):
    monkeypatch.setenv("SECONDLOOK_RATE", "2")
    c = TestClient(create_app(model=None))
    codes = [c.post("/api/check", json={"text": "hello there"}, headers=H).status_code for _ in range(3)]
    assert codes == [200, 200, 429]
