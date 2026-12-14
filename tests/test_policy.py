from pathlib import Path

import pytest

from guardgate import Policy, heuristic_risk

CONFIG = Path(__file__).resolve().parent.parent / "examples" / "gateway.yaml"


def test_example_policy_rules_first_match_wins():
    p = Policy.load(CONFIG)
    assert p.decide("bank", "transfer_money", {"amount": 50}).action == "allow"
    big = p.decide("bank", "transfer_money", {"amount": 5000})
    assert big.action == "approve" and big.rule == "big-transfers-need-a-human"
    assert p.decide("crm", "delete_customer_record", {}).action == "deny"
    assert p.decide("bank", "get_balance", {}).action == "allow"


def test_blocked_argument_patterns_win_over_rules():
    p = Policy.load(CONFIG)
    d = p.decide("bank", "get_balance", {"account_id": "x; DROP  TABLE accounts"})
    assert d.action == "deny" and d.rule == "deny_if_args_match"


def test_auto_default_uses_tool_name_heuristics_then_fails_safe():
    p = Policy.from_dict({"default": "auto"})
    assert p.decide("s", "searchDocuments", {}).action == "allow"
    assert p.decide("s", "send_invoice", {}).action == "approve"
    unknown = p.decide("s", "frobnicate", {})  # offline: no Claude judge -> human decides
    assert unknown.action == "approve" and unknown.rule == "fail-safe"


def test_heuristic_reads_camel_case_and_prefers_risk():
    assert heuristic_risk("getAndDeleteUser").action == "approve"
    assert heuristic_risk("listFiles").action == "allow"
    assert heuristic_risk("zzz") is None


@pytest.mark.parametrize("bad", [
    {"default": "maybe"},
    {"rules": [{"tool": "x", "action": "ignore"}]},
    {"rules": [{"action": "deny"}]},
    {"rules": [{"tool": "x", "action": "deny", "when": [{"arg": "a", "op": "approx", "value": 1}]}]},
])
def test_invalid_policies_are_rejected(bad):
    with pytest.raises(ValueError):
        Policy.from_dict(bad)


def test_conditions_handle_types_safely():
    p = Policy.from_dict({"default": "allow", "rules": [
        {"tool": "pay", "action": "deny", "when": [{"arg": "amount", "op": "gte", "value": 10}]}]})
    assert p.decide("s", "pay", {"amount": "not a number"}).action == "allow"
    assert p.decide("s", "pay", {"amount": "10"}).action == "deny"
    assert p.decide("s", "pay", {}).action == "allow"
