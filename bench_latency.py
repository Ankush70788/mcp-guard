"""Added latency over real stdio MCP: client -> server versus client -> mcp-guard -> server."""
import asyncio
import os
import statistics
import sys
import tempfile
import time

from mcp import ClientSession, StdioServerParameters, stdio_client

ROOT = os.path.dirname(os.path.abspath(__file__))
DEMO = [sys.executable, os.path.join(ROOT, "examples", "demo_server.py")]


async def measure(cmd, n=300):
    async with stdio_client(StdioServerParameters(command=cmd[0], args=cmd[1:], cwd=ROOT)) as (r, w), ClientSession(r, w) as s:
        await s.initialize()
        xs = []
        for i in range(n):
            t0 = time.perf_counter()
            res = await s.call_tool("search_docs", {"query": f"policy{i}"})
            xs.append((time.perf_counter() - t0) * 1e3)
            assert not res.is_error, res
        xs = sorted(xs[20:])  # drop warm-up
        return statistics.median(xs), xs[int(len(xs) * .95)]


async def main():
    import json
    with tempfile.TemporaryDirectory() as d:
        pol = json.load(open(os.path.join(ROOT, "policy.json")))
        pol["limits"]["max_calls_per_window"] = 10**9  # measure the pipeline, not the rate limiter
        json.dump(pol, open(f"{d}/p.json", "w"))
        base = [sys.executable, "-m", "mcpguard.proxy", "--policy", f"{d}/p.json", "--pins", f"{d}/pins.json", "--audit", f"{d}/a.jsonl"]
        proc = await asyncio.create_subprocess_exec(*base, "--pin", "--", *DEMO, cwd=ROOT)
        assert await proc.wait() == 0
        a, b = await measure(DEMO), await measure([*base, "--agent", "mail-agent", "--", *DEMO])
    print(f"direct:      p50 {a[0]:.1f} ms, p95 {a[1]:.1f} ms\nvia guard:   p50 {b[0]:.1f} ms, p95 {b[1]:.1f} ms\nadded:       p50 {b[0]-a[0]:.1f} ms, p95 {b[1]-a[1]:.1f} ms")


asyncio.run(main())
