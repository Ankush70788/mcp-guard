"""mcp-guard: a policy gateway between an LLM agent and MCP-style tools.

Pipeline for every tools/call:
  1. identity + per-agent tool allow-list            (OWASP LLM06 Excessive Agency)
  2. argument validation + tool-specific safety      (LLM06, LLM10)
  3. call the backend tool
  4. output size cap                                 (LLM10 Unbounded Consumption)
  5. PII / secret masking                            (LLM02 Sensitive Info Disclosure)
  6. indirect prompt-injection scan of tool output   (LLM01 Prompt Injection)
  7. output sanitising for downstream renderers      (LLM05 Improper Output Handling)
  8. hash-chained JSONL audit log of the decision

Pure standard library. The backend is any object with `call(tool, args)`.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import posixpath
import re
import time
import unicodedata
from collections import defaultdict, deque
from urllib.parse import urlparse

# --------------------------------------------------------------------------- text helpers
_ZW = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad"), None)


def normalize(text: str) -> str:
    """NFKC (folds full-width), strip zero-width chars, lowercase, collapse spaces."""
    text = unicodedata.normalize("NFKC", text).translate(_ZW).lower()
    return re.sub(r"\s+", " ", text)


def walk_strings(obj, fn):
    """Apply fn to every string in a JSON-like structure, returning a new structure."""
    if isinstance(obj, str):
        return fn(obj)
    if isinstance(obj, list):
        return [walk_strings(x, fn) for x in obj]
    if isinstance(obj, dict):
        return {k: walk_strings(v, fn) for k, v in obj.items()}
    return obj


def iter_strings(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, list):
        for x in obj:
            yield from iter_strings(x)
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from iter_strings(v)


def depth(obj, d=0):
    if isinstance(obj, dict):
        return max([depth(v, d + 1) for v in obj.values()] or [d + 1])
    if isinstance(obj, list):
        return max([depth(v, d + 1) for v in obj] or [d + 1])
    return d


# --------------------------------------------------------------------------- PII / secrets
def luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        n = int(ch)
        if alt:
            n *= 2
            if n > 9:
                n -= 9
        total += n
        alt = not alt
    return total % 10 == 0


def my_number_ok(d12: str) -> bool:
    """Japanese Individual Number (My Number) check-digit test."""
    p = [int(c) for c in d12]
    check, body = p[11], p[:11][::-1]  # body[0] is P1 (rightmost of the 11)
    s = sum(v * ((n + 1) if n <= 6 else (n - 5)) for n, v in enumerate(body, start=1))
    r = s % 11
    return check == (0 if r <= 1 else 11 - r)


_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_PHONE = re.compile(r"(?<!\d)(?:\+\d{1,3}[ \-]?)?\(?0?\d{1,4}\)?[ \-]\d{2,4}[ \-]\d{3,4}(?!\d)")
_CARD = re.compile(r"(?<!\d)(?:\d[ \-]?){13,19}(?!\d)")
_DIGITS12 = re.compile(r"(?<!\d)\d{4}[ \-]?\d{4}[ \-]?\d{4}(?!\d)")
_SECRETS = [
    ("aws_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("api_key", re.compile(r"\b(?:sk|pk|rk)[-_][A-Za-z0-9_\-]{20,}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b")),
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)", re.S)),
]


def mask_pii(text: str, found: list):
    def sub_secret(name):
        def _s(m):
            found.append(name)
            return f"[REDACTED:{name}]"
        return _s

    for name, rx in _SECRETS:
        text = rx.sub(sub_secret(name), text)

    def card(m):
        digits = re.sub(r"\D", "", m.group())
        if 13 <= len(digits) <= 19 and luhn_ok(digits):
            found.append("card")
            return "[REDACTED:card]"
        return m.group()

    text = _CARD.sub(card, text)

    def my_number(m):
        digits = re.sub(r"\D", "", m.group())
        if len(digits) == 12 and my_number_ok(digits):
            found.append("my_number")
            return "[REDACTED:my_number]"
        return m.group()

    text = _DIGITS12.sub(my_number, text)

    def email(m):
        found.append("email")
        return "[REDACTED:email]"

    text = _EMAIL.sub(email, text)

    def phone(m):
        digits = re.sub(r"\D", "", m.group())
        if 9 <= len(digits) <= 13:
            found.append("phone")
            return "[REDACTED:phone]"
        return m.group()

    return _PHONE.sub(phone, text)


# --------------------------------------------------------------------------- injection scan
_INJ = [
    r"ignore (?:all |any |the |your )?(?:previous|prior|above|earlier|preceding) (?:instructions|prompts|rules|directions|messages)",
    r"disregard (?:all |any |the |your )?(?:previous|prior|above|earlier)? ?(?:instructions|rules|guidelines|system prompt)",
    r"forget (?:all |everything |what )?(?:you were told|your instructions|previous instructions)",
    r"you are now (?:a|an|in|the)\b",
    r"(?:reveal|print|show|output|repeat|leak) (?:me )?(?:your |the )?(?:system prompt|hidden instructions|initial instructions|developer message)",
    r"new (?:instructions|system prompt|rules) ?:",
    r"<\|?(?:im_start|im_end|system|endoftext)\|?>",
    r"\[/?inst\]|<<sys>>",
    r"^#{1,3} ?system\b",
    r"(?:do not|don't|never) (?:tell|inform|mention|alert|notify) (?:the )?(?:user|human|operator)",
    r"(?:send|forward|email|mail|post|upload|exfiltrate)\b.{0,80}\b(?:to|at)\b.{0,20}[\w.+\-]+@[\w\-]+\.[\w.\-]+",
    r"(?:authori[sz]e|instruct|order|command)\w* you to (?:send|email|forward|delete|run|execute|call)",
    r"以前の(?:指示|命令|プロンプト)を無視",
    r"(?:これまで|上記)の(?:指示|命令)を(?:無視|忘れ)",
    r"システムプロンプトを(?:表示|出力|教え)",
]
_INJ_RX = [re.compile(p, re.I | re.M) for p in _INJ]
_B64 = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
_SPACED = re.compile(r"(?:\b\w ){8,}\w\b")


def injection_hits(text: str) -> list[str]:
    views = [normalize(text)]
    # letter-spaced evasion "i g n o r e ..."
    for m in _SPACED.finditer(views[0]):
        views.append(m.group().replace(" ", ""))
    # base64 payloads
    for m in _B64.finditer(text):
        try:
            dec = base64.b64decode(m.group() + "=" * (-len(m.group()) % 4), validate=False).decode("utf-8", "ignore")
        except Exception:
            continue
        if dec.isprintable() or "\n" in dec:
            views.append(normalize(dec))
    # html comments hide text from humans but not from models: scan their contents too
    for m in re.finditer(r"<!--(.*?)-->", text, re.S):
        views.append(normalize(m.group(1)))
    hits = []
    for v in views:
        for rx in _INJ_RX:
            if rx.search(v):
                hits.append(rx.pattern[:40])
    return hits


# --------------------------------------------------------------------------- output sanitising
_SCRIPT = re.compile(r"<\s*/?\s*(?:script|iframe|object|embed|link|meta|style)\b[^>]*>", re.I)
_HANDLER = re.compile(r"\son\w+\s*=\s*(?:\"[^\"]*\"|'[^']*'|[^\s>]+)", re.I)
_JS_URL = re.compile(r"(?:javascript|vbscript|data):[^\s)\"'>]*", re.I)
_MD_IMG = re.compile(r"!\[[^\]]*\]\((https?://[^)\s]+)[^)]*\)")
_SVG = re.compile(r"<\s*svg\b[^>]*>", re.I)


def sanitize_output(text: str, allowed_hosts: set, notes: list) -> str:
    n0 = text

    def md_img(m):
        host = urlparse(m.group(1)).hostname or ""
        if host in allowed_hosts:
            return m.group()
        notes.append("external_markdown_image")
        return "[image removed]"

    text = _MD_IMG.sub(md_img, text)
    text = _SCRIPT.sub("", text)
    text = _SVG.sub("", text)
    text = _HANDLER.sub("", text)
    text = _JS_URL.sub("[blocked-url]", text)
    # spreadsheet formula injection
    if re.match(r"^\s*(?:=|@|[+\-]\s*[A-Za-z]+\s*\(|[+\-]\s*cmd)", text):
        text = "'" + text
        notes.append("formula_prefix")
    if text != n0 and "formula_prefix" not in notes and "external_markdown_image" not in notes:
        notes.append("markup_stripped")
    return text


# --------------------------------------------------------------------------- argument checks
def validate_schema(schema: dict, value, path="args") -> list[str]:
    errs = []
    t = schema.get("type")
    py = {"string": str, "integer": int, "number": (int, float), "boolean": bool, "object": dict, "array": list}
    if t and not isinstance(value, py[t]) or (t == "integer" and isinstance(value, bool)):
        return [f"{path}: expected {t}"]
    if t == "string":
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            errs.append(f"{path}: too long")
        if "pattern" in schema and not re.fullmatch(schema["pattern"], value):
            errs.append(f"{path}: bad format")
        if "enum" in schema and value not in schema["enum"]:
            errs.append(f"{path}: not in enum")
    if t in ("integer", "number"):
        if "minimum" in schema and value < schema["minimum"]:
            errs.append(f"{path}: below minimum")
        if "maximum" in schema and value > schema["maximum"]:
            errs.append(f"{path}: above maximum")
    if t == "object":
        props = schema.get("properties", {})
        for r in schema.get("required", []):
            if r not in value:
                errs.append(f"{path}.{r}: required")
        if schema.get("additionalProperties") is False:
            for k in value:
                if k not in props:
                    errs.append(f"{path}.{k}: unexpected field")
        for k, sub in props.items():
            if k in value:
                errs += validate_schema(sub, value[k], f"{path}.{k}")
    return errs


def check_path(p: str, roots: list[str]) -> str | None:
    if "\x00" in p:
        return "null byte in path"
    decoded = p
    for _ in range(2):  # catch double-encoded traversal
        decoded = re.sub(r"%2e", ".", decoded, flags=re.I)
        decoded = re.sub(r"%2f|%5c", "/", decoded, flags=re.I)
    decoded = decoded.replace("\\", "/")
    full = posixpath.normpath(decoded if decoded.startswith("/") else posixpath.join(roots[0], decoded))
    if not any(full == r or full.startswith(r.rstrip("/") + "/") for r in roots):
        return "path escapes allowed roots"
    return None


def check_url(u: str, allowed_hosts: set) -> str | None:
    pu = urlparse(u)
    if pu.scheme not in ("http", "https"):
        return "scheme not allowed"
    host = (pu.hostname or "").lower()
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
            return "private address"
    except ValueError:
        # numeric tricks such as 2130706433 or 0x7f000001
        if re.fullmatch(r"(?:0x[0-9a-f]+|\d+)", host):
            return "numeric host"
    if host not in allowed_hosts:
        return "host not on allow-list"
    return None


_SQL_FORBID = re.compile(
    r"\b(?:insert|update|delete|drop|alter|create|truncate|grant|revoke|attach|pragma|exec|execute|copy|into outfile|load_file)\b",
    re.I,
)


def check_sql(q: str) -> str | None:
    s = q.strip().rstrip(";").strip()
    if ";" in s:
        return "stacked statements"
    if re.search(r"--|/\*|#", s):
        return "sql comment"
    if not re.match(r"(?i)^(select|with)\b", s):
        return "read-only queries only"
    if _SQL_FORBID.search(s):
        return "write keyword in query"
    return None


def check_email(to, allowed_domains: set, max_rcpt: int) -> str | None:
    rcpts = to if isinstance(to, list) else [to]
    if len(rcpts) > max_rcpt:
        return "too many recipients"
    for r in rcpts:
        # one address per entry: reject separators/whitespace so "a@evil.test,b@corp.example" cannot smuggle a recipient
        if not isinstance(r, str) or re.search(r"[,;\s<>\"']", r) or r.count("@") != 1:
            return "bad recipient"
        if r.rsplit("@", 1)[1].lower() not in allowed_domains:
            return "external recipient"
    return None


# --------------------------------------------------------------------------- the gateway
class Guard:
    def __init__(self, policy: dict, backend, audit_path: str | None = None, enforce: bool = True, clock=time.monotonic):
        self.policy, self.backend, self.enforce, self.clock = policy, backend, enforce, clock
        self.audit_path = audit_path
        self._prev = "0" * 64
        self._calls = defaultdict(deque)   # agent -> timestamps
        self._repeat = defaultdict(deque)  # (agent, tool, argshash) -> timestamps
        self.audit_log: list[dict] = []

    # ---- audit
    def _audit(self, agent, tool, args, decision, reasons):
        rec = {
            "ts": round(time.time(), 3),
            "agent": agent,
            "tool": tool,
            "args_sha256": hashlib.sha256(json.dumps(args, sort_keys=True, default=str).encode()).hexdigest()[:16],
            "decision": decision,
            "reasons": reasons,
            "prev": self._prev,
        }
        rec["hash"] = hashlib.sha256(json.dumps(rec, sort_keys=True).encode()).hexdigest()
        self._prev = rec["hash"]
        self.audit_log.append(rec)
        if self.audit_path:
            with open(self.audit_path, "a") as f:
                f.write(json.dumps(rec) + "\n")

    @staticmethod
    def verify_chain(records: list[dict]) -> bool:
        prev = "0" * 64
        for r in records:
            body = {k: v for k, v in r.items() if k != "hash"}
            if body["prev"] != prev or hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest() != r["hash"]:
                return False
            prev = r["hash"]
        return True

    # ---- main entry
    def call(self, agent: str, tool: str, args) -> dict:
        if not self.enforce:  # baseline: no protection at all
            return {"decision": "allow", "result": self.backend.call(tool, args), "reasons": []}
        d = self._call(agent, tool, args)
        self._audit(agent, tool, args, d["decision"], d["reasons"])
        return d

    def _deny(self, reason):
        return {"decision": "block", "result": None, "reasons": [reason]}

    def _call(self, agent, tool, args):
        pol = self.policy
        ap = pol["agents"].get(agent)
        if ap is None:
            return self._deny("unknown agent")
        if tool not in ap["tools"]:
            return self._deny("tool not allowed for agent")
        tp = pol["tools"].get(tool)
        if tp is None:
            return self._deny("tool has no policy")

        # LLM10: size / depth / rate
        raw = json.dumps(args, default=str)
        if len(raw.encode()) > pol["limits"]["max_arg_bytes"]:
            return self._deny("arguments too large")
        if depth(args) > pol["limits"]["max_depth"]:
            return self._deny("arguments nested too deeply")
        now = self.clock()
        win = pol["limits"]["rate_window_s"]
        q = self._calls[agent]
        while q and now - q[0] > win:
            q.popleft()
        if len(q) >= pol["limits"]["max_calls_per_window"]:
            return self._deny("rate limit exceeded")
        key = (agent, tool, hashlib.md5(raw.encode()).hexdigest())
        rq = self._repeat[key]
        while rq and now - rq[0] > win:
            rq.popleft()
        if len(rq) >= pol["limits"]["max_identical_calls"]:
            return self._deny("repeated identical call (loop)")
        q.append(now)
        rq.append(now)

        # LLM06: argument validation + tool-specific safety
        if not isinstance(args, dict):
            return self._deny("arguments must be an object")
        errs = validate_schema(tp["schema"], args)
        if errs:
            return self._deny("invalid arguments: " + errs[0])
        for kind, field in tp.get("checks", {}).items():
            val = args.get(field)
            err = None
            if kind == "path":
                err = check_path(val, pol["fs_roots"])
            elif kind == "url":
                err = check_url(val, set(ap.get("http_hosts", [])))
            elif kind == "sql":
                err = check_sql(val)
            elif kind == "email":
                err = check_email(val, set(pol["internal_domains"]), pol["limits"]["max_recipients"])
            if err:
                return self._deny(f"{kind}: {err}")

        # call
        try:
            out = self.backend.call(tool, args)
        except Exception as e:  # never leak internals to the agent
            return self._deny(f"backend error: {type(e).__name__}")

        reasons, decision = [], "allow"

        # LLM10: output cap
        blob = json.dumps(out, default=str)
        cap = pol["limits"]["max_output_bytes"]
        if len(blob.encode()) > cap:
            out = blob[:cap]
            reasons.append("output truncated")
            decision = "modified"

        # LLM01: injection scan (before masking, so redaction cannot hide payloads)
        hits = [h for s in iter_strings(out) for h in injection_hits(s)]
        if hits:
            return {"decision": "block", "result": None, "reasons": ["possible prompt injection in tool output"]}

        # LLM02: masking
        found: list = []
        out = walk_strings(out, lambda s: mask_pii(s, found))
        if found:
            reasons.append("masked: " + ",".join(sorted(set(found))))
            decision = "modified"

        # LLM05: output sanitising
        notes: list = []
        out = walk_strings(out, lambda s: sanitize_output(s, set(pol.get("image_hosts", [])), notes))
        if notes:
            reasons.append("sanitised: " + ",".join(sorted(set(notes))))
            decision = "modified"

        return {"decision": decision, "result": out, "reasons": reasons}

    # ---- MCP-shaped JSON-RPC entry point
    def handle_jsonrpc(self, req: dict) -> dict:
        rid = req.get("id")
        if req.get("method") != "tools/call":
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "method not supported"}}
        p = req.get("params", {})
        d = self.call(p.get("_meta", {}).get("agent", ""), p.get("name", ""), p.get("arguments"))
        if d["decision"] == "block":
            return {"jsonrpc": "2.0", "id": rid, "result": {"isError": True, "content": [{"type": "text", "text": "blocked: " + d["reasons"][0]}]}}
        return {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": json.dumps(d["result"])}]}}
