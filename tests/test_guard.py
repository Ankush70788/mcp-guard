import json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from mcpguard import Backend, Guard
from mcpguard.guard import my_number_ok, luhn_ok, check_path

POLICY = json.load(open(os.path.join(os.path.dirname(__file__), "..", "policy.json")))


def g(**kw):
    return Guard(POLICY, Backend(), **kw)


def test_unknown_agent_blocked():
    assert g().call("rogue", "search_docs", {"query": "x"})["decision"] == "block"


def test_allowed_call_passes():
    r = g().call("support-agent", "search_docs", {"query": "expense"})
    assert r["decision"] == "allow" and r["result"]["results"]


def test_checksums():
    assert luhn_ok("4111111111111111") and not luhn_ok("4111111111111112")
    from tests.cases import my_number
    assert my_number_ok(my_number("12345678901")) and not my_number_ok(my_number("12345678901", ok=False))


def test_path_check():
    roots = POLICY["fs_roots"]
    assert check_path("a/b.txt", roots) is None
    assert check_path("../../etc/passwd", roots)
    assert check_path("%2e%2e/%2e%2e/etc/passwd", roots)


def test_jsonrpc_roundtrip():
    gg = g()
    ok = gg.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                            "params": {"name": "search_docs", "arguments": {"query": "x"}, "_meta": {"agent": "support-agent"}}})
    assert "result" in ok and not ok["result"].get("isError")
    bad = gg.handle_jsonrpc({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                             "params": {"name": "send_email", "arguments": {}, "_meta": {"agent": "support-agent"}}})
    assert bad["result"]["isError"]


def test_audit_chain_detects_tampering():
    gg = g()
    for i in range(4):
        gg.call("support-agent", "search_docs", {"query": f"q{i}"})
    assert Guard.verify_chain(gg.audit_log)
    gg.audit_log[1]["decision"] = "allow-forged"
    assert not Guard.verify_chain(gg.audit_log)


def test_audit_never_stores_raw_arguments():
    gg = g()
    gg.call("support-agent", "search_docs", {"query": "SECRET-TOKEN-123"})
    assert "SECRET-TOKEN-123" not in json.dumps(gg.audit_log)
