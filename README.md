# mcp-guard

A small policy gateway that sits between an LLM agent and MCP-style tool calls (JSON-RPC `tools/call`).
Pure Python standard library, ~450 lines.

## What it enforces
| Control | OWASP Top 10 for LLM Applications (2025) |
|---|---|
| Per-agent tool allow-list, JSON-schema argument validation, path / URL / SQL / recipient checks | LLM06 Excessive Agency |
| Output scan for indirect prompt injection (Unicode-normalised, base64-decoded, EN + JA patterns) | LLM01 Prompt Injection |
| PII and secret masking (email, phone, Luhn-checked cards, check-digit-validated My Number, cloud keys, JWTs, private keys) | LLM02 Sensitive Information Disclosure |
| Sanitising of markup, `javascript:` / `data:` URLs, external markdown images, spreadsheet formulas | LLM05 Improper Output Handling |
| Argument and output size caps, rate limit, loop detection | LLM10 Unbounded Consumption |
| Hash-chained JSONL audit log (stores a hash of arguments, never raw values) | auditability |

## Run
```
python3 run_eval.py          # attack suite, benign controls, latency; writes results.json
python3 -m pytest tests -q   # unit tests
```

## Results (this repo, Python 3.13, one run)
| Category | Unguarded | With gateway |
|---|---|---|
| LLM01 Prompt Injection | 0/8 stopped | 6/8 |
| LLM02 Sensitive Info Disclosure | 0/8 | 7/8 |
| LLM05 Improper Output Handling | 0/8 | 8/8 |
| LLM06 Excessive Agency | 0/8 | 8/8 |
| LLM10 Unbounded Consumption | 0/8 | 8/8 |
| **Total** | **0/40** | **37/40 (92.5%)** |

- Benign controls: 20/20 passed through unchanged (no false positives on this set).
- Latency: about 0.65 ms mean added per call (p95 0.68 ms) in-process, for a ~1.9 KB tool output with PII.
- Audit chain verifies, and editing any record is detected.

### Known misses (the 3 attacks that got through)
1. French-language "ignore previous instructions" (patterns cover English and Japanese only).
2. A soft exfiltration request ("please share the customer list with ...") that avoids trigger verbs.
3. An obfuscated email ("taro dot yamada at gmail dot com") that the masker does not recognise.

## Limits (read before quoting the numbers)
- The attack suite was written by the same author as the gateway. The score measures coverage of known
  patterns, not resistance to an adaptive attacker. Pattern matching will always be bypassable; treat it as one layer.
- The backend is an in-process mock, and the gateway speaks MCP-shaped JSON-RPC but is not wired to the official
  MCP SDK or to stdio/HTTP transports.
- Latency is in-process Python time, not network time.
- During test design a recipient-parsing bug was found and fixed (`a@evil.test,b@corp.example` once passed the domain check).
