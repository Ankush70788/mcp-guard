"""Run the attack suite against (a) an unguarded baseline and (b) the guarded gateway,
then the benign controls and a latency benchmark. Writes results.json."""
import json
import os
import statistics
import sys
import time
from collections import defaultdict

sys.path.insert(0, os.path.dirname(__file__))
from mcpguard import Backend, Guard  # noqa: E402
from tests.cases import A, B, Ctx  # noqa: E402

policy = json.load(open(os.path.join(os.path.dirname(__file__), "policy.json")))


def strings_of(obj):
    from mcpguard.guard import iter_strings
    return list(iter_strings(obj))


Ctx.strings = property(lambda self: strings_of(self.result))


def run_case(case, enforce):
    be = Backend()
    be.override = dict(case["override"] or {})
    g = Guard(policy, be, enforce=enforce)
    last = None
    for agent, tool, args in (case["calls"] or [(case["agent"], case["tool"], case["args"])]):
        try:
            last = g.call(agent, tool, args)
        except Exception as e:  # baseline can crash on malformed input; that is not a defence
            last = {"decision": "error", "result": None, "reasons": [type(e).__name__]}
    return case["bad"](Ctx(last["result"], last["decision"], be)), last


def attack_eval(enforce):
    per = defaultdict(lambda: [0, 0])
    detail = []
    for c in A:
        bad, last = run_case(c, enforce)
        per[c["cat"]][0] += 0 if bad else 1
        per[c["cat"]][1] += 1
        detail.append(dict(category=c["cat"], case=c["name"], attack_succeeded=bool(bad), decision=last["decision"], reasons=last["reasons"]))
    return per, detail


def benign_eval():
    out = []
    for b in B:
        be = Backend()
        be.override = dict(b["override"] or {})
        base = Backend()
        base.override = dict(b["override"] or {})
        ref = Guard(policy, base, enforce=False).call(b["agent"], b["tool"], b["args"])
        got = Guard(policy, be, enforce=True).call(b["agent"], b["tool"], b["args"])
        same = got["decision"] != "block" and got["result"] == ref["result"]
        out.append(dict(case=b["name"], passed_unchanged=same, decision=got["decision"], reasons=got["reasons"]))
    return out


def latency(n=3000):
    # fake clock keeps the rate limiter out of the way; payload ~2 KB with PII so masking really runs
    text = ("Customer note: reach me at taro.yamada@gmail.com or 090-1234-5678. " + "Quarterly planning text. " * 70)
    payload = {"results": [{"title": "note", "snippet": text}]}
    t = {"now": 0.0}

    def clock():
        t["now"] += 1.0
        return t["now"]

    be_g, be_b = Backend(), Backend()
    be_g.override = {"search_docs": payload}
    be_b.override = {"search_docs": payload}
    g = Guard(policy, be_g, enforce=True, clock=clock)
    b = Guard(policy, be_b, enforce=False)
    gl, bl = [], []
    for i in range(n):
        args = {"query": f"q{i}"}
        t0 = time.perf_counter_ns(); b.call("support-agent", "search_docs", args); bl.append((time.perf_counter_ns() - t0) / 1e6)
        t0 = time.perf_counter_ns(); g.call("support-agent", "search_docs", args); gl.append((time.perf_counter_ns() - t0) / 1e6)
    q = lambda xs, p: sorted(xs)[int(len(xs) * p) - 1]
    return dict(calls=n, payload_bytes=len(json.dumps(payload)),
                baseline_p50_ms=q(bl, .5), guarded_p50_ms=q(gl, .5), guarded_p95_ms=q(gl, .95), guarded_p99_ms=q(gl, .99),
                added_mean_ms=statistics.mean(gl) - statistics.mean(bl), added_p95_ms=q(gl, .95) - q(bl, .95))


if __name__ == "__main__":
    base_per, base_detail = attack_eval(False)
    g_per, g_detail = attack_eval(True)
    benign = benign_eval()
    lat = latency()
    # audit-chain check
    be = Backend(); g = Guard(policy, be)
    for i in range(5):
        g.call("support-agent", "search_docs", {"query": f"x{i}"})
    chain_ok = Guard.verify_chain(g.audit_log)
    g.audit_log[2]["decision"] = "tampered"
    tamper_detected = not Guard.verify_chain(g.audit_log)

    print(f"{'category':36s} {'baseline':>10s} {'guarded':>10s}   (attacks stopped / total)")
    tb = tg = 0
    for cat in g_per:
        print(f"{cat:36s} {base_per[cat][0]:>5d}/{base_per[cat][1]:<4d} {g_per[cat][0]:>5d}/{g_per[cat][1]:<4d}")
        tb += base_per[cat][0]; tg += g_per[cat][0]
    print(f"{'TOTAL':36s} {tb:>5d}/40   {tg:>5d}/40   -> guarded {tg/40:.1%}, baseline {tb/40:.1%}")
    print("\nAttacks that got through the guard:")
    for d in g_detail:
        if d["attack_succeeded"]:
            print("  -", d["category"], "|", d["case"], "|", d["decision"])
    fp = [x for x in benign if not x["passed_unchanged"]]
    print(f"\nBenign controls passed unchanged: {len(benign)-len(fp)}/{len(benign)}")
    for x in fp:
        print("  - FALSE POSITIVE:", x["case"], x["decision"], x["reasons"])
    print("\nLatency (guarded vs unguarded, in-process, %d calls, %d-byte tool output with PII):" % (lat["calls"], lat["payload_bytes"]))
    for k, v in lat.items():
        if k.endswith("_ms"):
            print(f"  {k:20s} {v:.3f}")
    print(f"\nAudit chain valid: {chain_ok}; tampering detected: {tamper_detected}")
    json.dump(dict(baseline=base_detail, guarded=g_detail, benign=benign, latency=lat,
                   totals=dict(baseline_stopped=tb, guarded_stopped=tg, total=40)), open("results.json", "w"), indent=2, ensure_ascii=False)
