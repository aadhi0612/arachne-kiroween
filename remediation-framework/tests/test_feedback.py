from fastapi import FastAPI
from fastapi.testclient import TestClient

from remediation.api.feedback_routes import feedback_router
from remediation.store.item.feedback import ItemFeedback
from remediation.store.memory_items import MemoryItemStore


def _client(store):
    app = FastAPI()
    app.include_router(feedback_router(lambda: store))
    return TestClient(app)


def test_message_is_stored_with_optional_signup():
    store = ItemFeedback(MemoryItemStore())
    c = _client(store)
    r = c.post("/api/public/feedback", json={"kind": "idea", "message": " add Slack ", "email": "a@b.co", "updates": True})
    assert r.status_code == 202
    [m] = store.list()
    assert (m["kind"], m["message"], m["email"], m["updates"]) == ("idea", "add Slack", "a@b.co", True)


def test_bad_input_and_honeypot_store_nothing():
    store = ItemFeedback(MemoryItemStore())
    c = _client(store)
    for body in ({"message": "   "}, {"message": "x", "email": "nope"}, {"message": "x", "updates": True},
                 {"message": "x" * 2001}):
        assert c.post("/api/public/feedback", json=body).status_code == 422
    assert c.post("/api/public/feedback", json={"message": "spam", "website": "http://x"}).status_code == 202
    assert store.list() == []


def test_rate_limit_and_daily_cap():
    c = _client(ItemFeedback(MemoryItemStore()))
    codes = [c.post("/api/public/feedback", json={"message": "hi"}).status_code for _ in range(6)]
    assert codes == [202] * 5 + [429]
    capped = ItemFeedback(MemoryItemStore(), daily_cap=1)
    assert capped.add("feedback", "one", "", False) is True
    assert capped.add("feedback", "two", "", False) is False
    assert len(capped.list()) == 1


def test_no_store_is_unavailable():
    assert _client(None).post("/api/public/feedback", json={"message": "hi"}).status_code == 503
