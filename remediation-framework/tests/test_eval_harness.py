from remediation import evalharness as E
from conftest import ROOT


def test_eval_matrix_runs_and_orders_strategies():
    rows = E.run_matrix(ROOT)
    s = E.summarize(rows)
    verified = {k: v["outcomes"].get("verified", 0) for k, v in s.items()}
    assert verified[("plain_bump", False)] == 0                                   # naive bump never verifies on this set
    assert verified[("resolver", False)] > verified[("plain_bump", False)]
    assert verified[("resolver_agent", True)] > verified[("resolver_agent", False)]    # pack facts matter to the (mock) agent
    assert verified[("resolver", True)] == verified[("resolver", False)]               # no agent => pack is inert, reported as such
    md = E.markdown(rows)
    assert "MockLLM" in md and "NOT evidence about a real model" in md
