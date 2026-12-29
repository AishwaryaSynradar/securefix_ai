import json

import pytest

from evals import run_eval
from securefix.llm import LLMError


class MeteredLLM:
    def __init__(self, answer=None, usage=None):
        self.answer = answer or {}
        self.usage = usage
        self.last_usage = None
        self.prompts = []

    def complete_json(self, system, user, model):
        self.prompts.append(user)
        self.last_usage = self.usage
        if isinstance(self.answer, Exception):
            raise self.answer
        return dict(self.answer)


def test_records_tokens_cost_and_reservation():
    client = run_eval.BudgetedClient(MeteredLLM(usage={"input_tokens": 1000, "output_tokens": 100}), 1.0)
    step = client.begin_step("triage", "gpt-4o", "system", "user")
    client.complete_json("system", "user", "gpt-4o")
    call = client.calls[0]
    assert call["usage"] == {"input_tokens": 1000, "output_tokens": 100}
    assert call["estimated_cost_usd"] == pytest.approx(0.0035) == client.spent
    assert call["step_reserved_usd"] == step > 2 * call["reserved_usd"]
    assert call["pricing_usd_per_1m"] == {"input": 2.5, "output": 10.0}


def test_step_reserves_request_and_repair():
    probe = run_eval.BudgetedClient(MeteredLLM(), 1.0)
    one = probe.worst("gpt-4o", len("systemuser"))
    client = run_eval.BudgetedClient(MeteredLLM(), one * 1.5)
    with pytest.raises(run_eval.BudgetExceeded):
        client.begin_step("triage", "gpt-4o", "system", "user")


def test_each_request_is_rechecked_and_missing_usage_charged():
    llm = MeteredLLM(LLMError("timeout"))
    client = run_eval.BudgetedClient(llm, 1.0)
    worst = client.worst("gpt-4o", 2)
    client.max_cost = worst * 1.5
    with pytest.raises(LLMError):
        client.complete_json("s", "u", "gpt-4o")
    assert client.spent == pytest.approx(worst) and client.calls[0]["usage"] is None
    with pytest.raises(run_eval.BudgetExceeded):
        client.complete_json("s", "u", "gpt-4o")
    assert len(llm.prompts) == 1


@pytest.mark.parametrize("prices", [{}, {"m": (1.0, 0)}, {"m": (1.0,)}, {"m": (float("nan"), 1.0)}])
def test_unknown_or_invalid_prices_block(prices):
    with pytest.raises(ValueError):
        run_eval.check_prices(["m"], prices)


def test_cli_blocks_unknown_model_before_creating_output(monkeypatch):
    monkeypatch.setattr(run_eval, "OpenAIJSONClient", lambda *a, **k: pytest.fail("client created"))
    with pytest.raises(SystemExit):
        run_eval.main(["--review-model", "mystery"])


def test_correction_runs_once_within_the_same_budget(tmp_path):
    (tmp_path / "usage.json").write_text(json.dumps({"estimated_cost_usd": 1.0, "max_cost_usd": 3.0}))
    (tmp_path / "correction-usage.json").write_text("{}")
    with pytest.raises(SystemExit):
        run_eval.main(["--review-model", "gpt-4o", "--fix-model", "gpt-4o", "--correct", str(tmp_path)])


def test_budget_stop_skips_remaining_scenarios():
    llm = MeteredLLM(usage={"input_tokens": 1, "output_tokens": 1})
    results = run_eval.evaluate(run_eval.Runner(run_eval.BudgetedClient(llm, 0.001), "gpt-4o", "gpt-4o"))
    assert len(results) == 12 and {r["status"] for r in results} == {"skipped"} and not llm.prompts


def test_every_scenario_builds_and_reserves_the_real_prompt():
    llm = MeteredLLM(usage={"input_tokens": 10, "output_tokens": 10})
    reserved = []
    client = run_eval.BudgetedClient(llm, 100.0)
    begin = client.begin_step

    def spy(name, model, system, user):
        reserved.append(user)
        return begin(name, model, system, user)

    client.begin_step = spy
    results = run_eval.evaluate(run_eval.Runner(client, "gpt-4o", "gpt-4o"))
    assert all(r["status"] == "done" and r["steps"] for r in results)
    for r in results:
        for s in r["steps"]:
            assert client.calls[s["calls"][0]]["input"] == reserved.pop(0)
    assert not reserved
