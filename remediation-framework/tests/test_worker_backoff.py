"""Worker idle backoff: 2s doubling to a cap, reset after a job, pool dropped while fully idle."""
import pytest
from remediation import worker as wmod
from remediation.worker import Worker


class _Engine:
    def __init__(self): self.disposed = 0
    def dispose(self): self.disposed += 1


class _Store:
    def __init__(self):
        self.db = type("DB", (), {})()
        self.db.engine = _Engine()

    def bind(self, scope):
        return type("Repos", (), {"jobs": object()})()


class _Svc:
    def __init__(self):
        self.storage = _Store()
        self.db = self.storage.db


class _Stop(Exception):
    pass


def test_backoff_doubles_to_cap_and_resets_after_a_job(monkeypatch):
    svc = _Svc()
    w = Worker(svc, "t", poll=2.0, max_poll=30)
    results = iter([False, False, False, False, False, True, False])
    monkeypatch.setattr(w, "run_once", lambda: next(results))
    sleeps = []
    def sleep(d):
        sleeps.append(d)
        if len(sleeps) == 6: raise _Stop
    monkeypatch.setattr(wmod.time, "sleep", sleep)
    monkeypatch.delenv("SYNC_INTERVAL_HOURS", raising=False)
    with pytest.raises(_Stop):
        w.run_forever()
    assert sleeps == [2.0, 4.0, 8.0, 16.0, 30.0, 2.0]
    assert svc.db.engine.disposed == 1          # only at the cap


def test_max_poll_from_env_and_never_below_poll(monkeypatch):
    monkeypatch.setenv("WORKER_MAX_POLL_SECONDS", "45")
    assert Worker(_Svc(), "t").max_poll == 45.0
    assert Worker(_Svc(), "t", poll=5.0, max_poll=1).max_poll == 5.0
