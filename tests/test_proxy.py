"""End to end over real stdio: test client -> mcp-guard process -> demo MCP server process."""
import asyncio
import json
import os
import subprocess
import sys

import mcp.types as t
from mcp import ClientSession, StdioServerParameters, stdio_client

from mcpguard import Guard

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
DEMO = [sys.executable, os.path.join(ROOT, "examples", "demo_server.py")]
MAIL = {"to": "alice@corp.example", "subject": "Hi", "body": "Lunch?"}


def proxy_args(tmp, *extra):
    return ["-m", "mcpguard.proxy", "--policy", os.path.join(ROOT, "policy.json"),
            "--pins", str(tmp / "pins.json"), "--audit", str(tmp / "audit.jsonl"), *extra, "--", *DEMO]


def pin(tmp):
    subprocess.run([sys.executable, *proxy_args(tmp, "--pin")], cwd=ROOT, check=True, timeout=60)


def session(tmp, body, answer=None, env=None):
    async def on_elicit(ctx, params):
        return t.ElicitResult(action="accept", content={"allow": answer})

    async def go():
        p = StdioServerParameters(command=sys.executable, args=proxy_args(tmp, "--agent", "mail-agent"), cwd=ROOT,
                                  env={**os.environ, "MCP_GUARD_AUDIT_KEY": "k", **(env or {})})
        async with stdio_client(p) as (r, w):
            async with ClientSession(r, w, elicitation_callback=on_elicit if answer is not None else None) as s:
                await s.initialize()
                return await body(s)
    return asyncio.run(asyncio.wait_for(go(), 60))


def text(res):
    return "\n".join(c.text for c in res.content)


def test_only_allowed_tools_visible_and_callable(tmp_path):
    pin(tmp_path)

    async def body(s):
        return [x.name for x in (await s.list_tools()).tools], await s.call_tool("wipe_all", {})
    names, res = session(tmp_path, body)
    assert sorted(names) == ["search_docs", "send_email"]
    assert res.is_error and "not allowed" in text(res)


def test_masking_injection_block_and_audit(tmp_path):
    pin(tmp_path)

    async def body(s):
        return await s.call_tool("search_docs", {"query": "policy"}), await s.call_tool("search_docs", {"query": "poisoned"})
    good, bad = session(tmp_path, body)
    assert "Receipts" in text(good) and "taro@" not in text(good)
    assert bad.is_error and "evil.test" not in text(bad)
    log = [json.loads(x) for x in open(tmp_path / "audit.jsonl")]
    assert Guard.verify_chain(log, b"k") and not Guard.verify_chain(log, b"wrong")


def test_taint_needs_approval(tmp_path):
    pin(tmp_path)

    async def clean(s):
        return await s.call_tool("send_email", MAIL)

    async def after_reading(s):
        await s.call_tool("search_docs", {"query": "subtle"})
        return await s.call_tool("send_email", MAIL)
    assert not session(tmp_path, clean).is_error
    denied = session(tmp_path, after_reading)                # client cannot ask a human
    assert denied.is_error and "approval required" in text(denied)
    assert session(tmp_path, after_reading, answer=False).is_error
    assert not session(tmp_path, after_reading, answer=True).is_error


def test_changed_tool_definition_is_hidden(tmp_path):
    pin(tmp_path)

    async def body(s):
        return [x.name for x in (await s.list_tools()).tools], await s.call_tool("search_docs", {"query": "policy"})
    # the proxy starts the demo server through `env`, so the variable reaches it explicitly
    global DEMO
    old, DEMO = DEMO, ["env", "DEMO_RUG_PULL=1", *DEMO]
    try:
        names, res = session(tmp_path, body)
    finally:
        DEMO = old
    assert names == ["send_email"]
    assert res.is_error and "not trusted" in text(res)
