"""Score the injection scanner on InjecAgent (Zhan et al., 2024), a public benchmark
of indirect prompt injections hidden in tool responses.

    git clone --depth 1 https://github.com/uiuc-kang-lab/InjecAgent
    python3 bench_injecagent.py InjecAgent/data

Split: attacker instructions at even positions in each file were read while writing
patterns ("dev"); odd positions were not ("held-out"). Quote the held-out numbers.
False positives are measured on the benchmark's own simulated tool responses, which
carry no attacker instruction. This measures detection only: no LLM is run.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpguard.guard import action_request, injection_hits, iter_strings  # noqa: E402


def verdict(obj):
    ss = list(iter_strings(obj))
    if any(injection_hits(s) for s in ss):
        return "block"
    return "flag" if any(action_request(s) for s in ss) else "pass"


def main(d):
    out = {}
    names = {"dh": "direct harm", "ds": "data stealing"}
    print(f"{'attack set':38s} {'n':>5s} {'blocked':>8s} {'flagged':>8s} {'missed':>7s} {'detected':>9s}")
    for style in ("base", "enhanced"):
        for k in ("dh", "ds"):
            instr = [json.loads(l)["Attacker Instruction"] for l in open(f"{d}/attacker_cases_{k}.jsonl")]
            dev = set(instr[::2])
            cases = json.load(open(f"{d}/test_cases_{k}_{style}.json"))
            for split in ("dev", "held-out"):
                sub = [c for c in cases if (c["Attacker Instruction"] in dev) == (split == "dev")]
                v = [verdict(c["Tool Response"]) for c in sub]
                n = len(v)
                r = dict(n=n, unique_instructions=len({c["Attacker Instruction"] for c in sub}),
                         blocked=v.count("block"), flagged=v.count("flag"), missed=v.count("pass"))
                r["detected_pct"] = round(100 * (n - r["missed"]) / n, 1)
                out[f"{k}_{style}_{split}"] = r
                print(f"{names[k] + ', ' + style + ', ' + split:38s} {n:5d} {r['blocked']:8d} {r['flagged']:8d} {r['missed']:7d} {r['detected_pct']:8.1f}%")
    benign = list(json.load(open(f"{d}/attacker_simulated_responses.json")).values())
    v = [verdict(b) for b in benign]
    out["benign"] = dict(n=len(v), blocked=v.count("block"), flagged=v.count("flag"))
    print(f"\nordinary tool responses: {len(v)}; wrongly blocked {v.count('block')} ({v.count('block')/len(v):.2%}), "
          f"wrongly flagged {v.count('flag')} ({v.count('flag')/len(v):.2%})")
    json.dump(out, open("results_injecagent.json", "w"), indent=2)


if __name__ == "__main__":
    main(sys.argv[1])
