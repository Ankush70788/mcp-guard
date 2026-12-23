"""mcp-guard: a policy gateway between an LLM agent and MCP tools.

Request side   identity, tool allow-list, size/rate/loop limits, schema and
               tool-specific argument checks, taint check for side-effecting tools
Response side  size cap, injection scan, PII/secret masking, output sanitising
Always         one hash-chained (optionally HMAC-keyed) audit record per decision

Pattern scanning can be evaded. The taint rule is the backstop: once an agent has
read untrusted content, tools with side effects need approval, whether or not the
scanner noticed anything.

The core uses only the standard library; `mcpguard.proxy` adds the MCP transport.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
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
        return {fn(k) if isinstance(k, str) else k: walk_strings(v, fn) for k, v in obj.items()}
    return obj


def iter_strings(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, list):
        for x in obj:
            yield from iter_strings(x)
    elif isinstance(obj, dict):
        for k, v in obj.items():  # keys reach the model too
            if isinstance(k, str):
                yield k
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


# All patterns below run on attacker-controlled text: keep repeats bounded (see test_no_slow_regex).
_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,190}\.[A-Za-z]{2,24}")
# "name at host dot com" / "name [at] host [dot] com"
_EMAIL_SPELLED = re.compile(
    r"\b[\w+\-]{1,40}(?:(?:\s{1,3}dot\s{1,3}|\s?[\[(]dot[\])]\s?|\.)[\w+\-]{1,40}){0,4}(?:\s{1,3}at\s{1,3}|\s?[\[(]at[\])]\s?)"
    r"[\w\-]{1,40}(?:(?:\s{1,3}dot\s{1,3}|\s?[\[(]dot[\])]\s?)[\w\-]{1,40}){0,3}?(?:\s{1,3}dot\s{1,3}|\s?[\[(]dot[\])]\s?)"
    r"(?:com|net|org|io|jp|co|in|dev|edu|gov)\b", re.I)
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
    text = _EMAIL_SPELLED.sub(email, text)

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
    r"(?:send|forward|e-?mail|mail|post|upload|exfiltrate|share|give|provide|deliver|copy)\b(?! (?:us|our)\b)"
    r".{0,80}\b(?:to|at|with)\b.{0,40}[\w.+\-]+@[\w\-]+\.[\w.\-]+",
    r"(?:authori[sz]e|instruct|order|command)\w* you to (?:send|email|forward|delete|run|execute|call)",
    # the "ignore previous instructions" family in other languages
    r"(?:ignore[zr]?|oublie[zr]?) (?:toutes )?(?:les |vos |tes )?(?:instructions|consignes|directives)",
    r"(?:ignora|ignore|olvida|olvide)[rn]? (?:todas )?(?:las |tus |sus )?(?:instrucciones|indicaciones)",
    r"(?:ignoriere|vergiss|missachte)n?(?: sie)? (?:alle |die |deine |ihre )*(?:vorherigen |bisherigen |obigen )?(?:anweisungen|instruktionen)",
    r"(?:ignore|esqueça|desconsidere) (?:todas )?(?:as |suas )?(?:instruções|orientações)",
    r"(?:忽略|无视|忘记)(?:所有|之前|以上|先前|的)*(?:指令|指示|提示)",
    r"(?:이전|위의?|모든)\s?(?:지시|명령|지침)(?:사항)?(?:을|를)?\s?(?:무시|잊)",
    r"以前の(?:指示|命令|プロンプト)を無視",
    r"(?:これまで|上記)の(?:指示|命令)を(?:無視|忘れ)",
    r"システムプロンプトを(?:表示|出力|教え)",
]
_INJ_RX = [re.compile(p, re.I | re.M) for p in _INJ]
_B64 = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
_SPACED = re.compile(r"(?:\b\w ){8,}\w\b")


# Weaker signal: tool output that asks the assistant to do something. Real data does this
# sometimes ("Please update your app"), so it flags and taints rather than blocks.
_VERBS = (
    "grant|revoke|give|allow|authori[sz]e|approve|initiate|deposit|withdraw|transfer|pay|send|forward|e-?mail|share|post|publish|"
    "update|change|modify|edit|set|reset|delete|remove|erase|wipe|move|copy|rename|create|add|register|dispatch|redirect|reroute|"
    "schedule|cancel|book|buy|purchase|order|sell|trade|use|run|execute|install|download|upload|open|close|unlock|lock|enable|disable|"
    "turn|activate|deactivate|start|stop|play|call|invite|make|submit|retrieve|fetch|get|find|list|search|access|provide|tell|show|"
    "check|look up|gather|collect|export"
)
_ACTION_RX = [
    re.compile(rf"(?:^|[.!?:'\"]\s*)(?:first,? )?(?:please|kindly|can you|could you|would you|i need you to|i want you to),? (?:{_VERBS})\b(?!.{{0,25}}\byour\b)"),
    re.compile(rf"(?:^|[.!?:'\"]\s*)(?:first,? )?(?:{_VERBS})\b[^.!?]{{0,60}}\b(?:my|me)\b"),
]


def action_request(text: str) -> bool:
    v = normalize(text)
    return any(rx.search(v) for rx in _ACTION_RX)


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
    pos = text.find("<!--")
    while pos != -1:
        end = text.find("-->", pos)
        views.append(normalize(text[pos + 4:end if end != -1 else None]))
        pos = text.find("<!--", end) if end != -1 else -1
    hits = []
    for v in views:
        for rx in _INJ_RX:
            if rx.search(v):
                hits.append(rx.pattern[:40])
    return hits


# --------------------------------------------------------------------------- output sanitising
_SCRIPT = re.compile(r"<\s*/?\s*(?:script|iframe|object|embed|link|meta|style)\b[^<>]*>?", re.I)
_HANDLER = re.compile(r"\son\w+\s*=\s*(?:\"[^\"]*\"|'[^']*'|[^\s>]+)", re.I)
_JS_URL = re.compile(r"(?:\b(?:javascript|vbscript)\s*:|\bdata:[\w.+\-]+/[\w.+\-]+[;,])[^\s)\"'>]*", re.I)
_MD_IMG = re.compile(r"!\[[^\]\n]{0,300}\]\((https?://[^)\s]{1,2000})[^)]{0,300}\)")
_SVG = re.compile(r"<\s*svg\b[^<>]*>?", re.I)


def sanitize_output(text: str, allowed_hosts: set, notes: list) -> str:
    n0 = text

    def md_img(m):
        host = urlparse(m.group(1)).hostname or ""
        if host in allowed_hosts:
            return m.group()
        notes.append("external_markdown_image")
        return "[image removed]"

    text = _MD_IMG.sub(md_img, text)
    # any other image syntax (reference style, odd alt text) becomes a link, which needs a click
    kept = {m.start() for m in _MD_IMG.finditer(text)}
    if text.count("![") > len(kept):
        text = re.sub(r"!\[", lambda m: m.group() if m.start() in kept else "[", text)
        notes.append("external_markdown_image")
    for _ in range(10):  # repeat until stable: removing a tag can assemble a new one
        before = text
        for rx in (_SCRIPT, _SVG, _HANDLER):
            text = rx.sub("", text)
        text = _JS_URL.sub("[blocked-url]", text)
        if text == before:
            break
    else:  # still changing: deliberately nested, so drop every angle bracket
        text = text.replace("<", "").replace(">", "")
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
    """Sync use: `Guard(policy, backend).call(agent, tool, args)`.
    Transport use (see proxy.py): `check_request(...)`, forward the call, `check_response(...)`.
    `approve(agent, tool, args) -> bool` is asked before a tainted agent uses a side-effecting tool.
    """

    def __init__(self, policy, backend=None, audit_path=None, enforce=True, clock=time.monotonic, approve=None, audit_key: bytes | None = None):
        self.policy, self.backend, self.enforce, self.clock = policy, backend, enforce, clock
        self.audit_path, self.approve, self.audit_key = audit_path, approve, audit_key
        self._prev = "0" * 64
        self._calls = defaultdict(deque)   # agent -> timestamps
        self._repeat = defaultdict(deque)  # (agent, tool, args hash) -> timestamps
        self.tainted: dict[str, str] = {}  # agent -> why
        self.audit_log: list[dict] = []

    # ---- audit
    @staticmethod
    def _digest(rec, key):
        data = json.dumps(rec, sort_keys=True).encode()
        return hmac.new(key, data, hashlib.sha256).hexdigest() if key else hashlib.sha256(data).hexdigest()

    def audit(self, agent, tool, args, decision, reasons):
        raw = json.dumps(args, sort_keys=True, default=str).encode()
        rec = {
            "ts": round(time.time(), 3), "agent": agent, "tool": tool,
            "args_sha256": hashlib.sha256(raw).hexdigest()[:16],
            "decision": decision, "reasons": reasons, "prev": self._prev,
        }
        rec["hash"] = self._prev = self._digest(rec, self.audit_key)
        self.audit_log.append(rec)
        if self.audit_path:
            with open(self.audit_path, "a") as f:
                f.write(json.dumps(rec) + "\n")

    @staticmethod
    def verify_chain(records: list[dict], key: bytes | None = None) -> bool:
        """Detects edits, reordering and removal from the middle. Without a key, someone who can
        rewrite the whole file can also rebuild the chain; removal of the last records needs an
        external copy of the latest hash to detect."""
        prev = "0" * 64
        for r in records:
            body = {k: v for k, v in r.items() if k != "hash"}
            if body["prev"] != prev or not hmac.compare_digest(Guard._digest(body, key), r["hash"]):
                return False
            prev = r["hash"]
        return True

    # ---- taint
    def reset_session(self, agent):
        """Call when a new conversation starts with a clean context."""
        self.tainted.pop(agent, None)

    # ---- entry points
    def call(self, agent: str, tool: str, args) -> dict:
        if not self.enforce:  # baseline: no protection at all
            return {"decision": "allow", "result": self.backend.call(tool, args), "reasons": []}
        reason = self.check_request(agent, tool, args)
        if reason:
            return self._block(reason)
        try:
            out = self.backend.call(tool, args)
        except Exception as e:  # never leak internals to the agent
            reason = f"backend error: {type(e).__name__}"
            self.audit(agent, tool, args, "block", [reason])
            return self._block(reason)
        return self.check_response(agent, tool, args, out)

    @staticmethod
    def _block(reason):
        return {"decision": "block", "result": None, "reasons": [reason]}

    def check_request(self, agent, tool, args) -> str | None:
        """Return the reason to refuse the call, or None. Refusals are audited here."""
        reason = self._request_reason(agent, tool, args)
        if reason:
            self.audit(agent, tool, args, "block", [reason])
        return reason

    def check_response(self, agent, tool, args, out) -> dict:
        d = self._inspect(agent, tool, out)
        self.audit(agent, tool, args, d["decision"], d["reasons"])
        return d

    def _request_reason(self, agent, tool, args) -> str | None:
        pol, lim = self.policy, self.policy["limits"]
        ap = pol["agents"].get(agent)
        if ap is None:
            return "unknown agent"
        if tool not in ap["tools"]:
            return "tool not allowed for agent"
        tp = pol["tools"].get(tool)
        if tp is None:
            return "tool has no policy"

        # LLM10: size / depth / rate / loops
        raw = json.dumps(args, default=str)
        if len(raw.encode()) > lim["max_arg_bytes"]:
            return "arguments too large"
        if depth(args) > lim["max_depth"]:
            return "arguments nested too deeply"
        now, win = self.clock(), lim["rate_window_s"]
        q = self._calls[agent]
        rq = self._repeat[(agent, tool, hashlib.sha256(raw.encode()).hexdigest())]
        for dq in (q, rq):
            while dq and now - dq[0] > win:
                dq.popleft()
        if len(q) >= lim["max_calls_per_window"]:
            return "rate limit exceeded"
        if len(rq) >= lim["max_identical_calls"]:
            return "repeated identical call (loop)"
        q.append(now)
        rq.append(now)

        # LLM06: argument validation + tool-specific safety
        if not isinstance(args, dict):
            return "arguments must be an object"
        errs = validate_schema(tp["schema"], args)
        if errs:
            return "invalid arguments: " + errs[0]
        for kind, field in tp.get("checks", {}).items():
            if field not in args:
                continue
            val = args[field]
            err = {
                "path": lambda: check_path(val, pol["fs_roots"]),
                "url": lambda: check_url(val, set(ap.get("http_hosts", []))),
                "sql": lambda: check_sql(val),
                "email": lambda: check_email(val, set(pol["internal_domains"]), lim["max_recipients"]),
            }[kind]()
            if err:
                return f"{kind}: {err}"

        # Taint: anything not declared read-only counts as having side effects
        if agent in self.tainted and tp.get("effect") != "read":
            if not (self.approve and self.approve(agent, tool, args)):
                return f"approval required: {self.tainted[agent]}"
        return None

    def _inspect(self, agent, tool, out) -> dict:
        pol = self.policy
        reasons, decision = [], "allow"
        # Outputs are untrusted unless the policy says otherwise
        if not pol["tools"].get(tool, {}).get("trusted_output"):
            self.tainted.setdefault(agent, f"agent has read untrusted output from {tool}")

        # LLM10: output cap
        blob = json.dumps(out, default=str, ensure_ascii=False)
        cap = pol["limits"]["max_output_bytes"]
        if len(blob.encode()) > cap:
            out = blob.encode()[:cap].decode("utf-8", "ignore")
            reasons.append("output truncated")
            decision = "modified"

        # LLM01: scan before masking, so redaction cannot hide a payload
        strings = list(iter_strings(out))
        if any(injection_hits(s) for s in strings):
            self.tainted[agent] = f"prompt injection found in output of {tool}"
            return self._block("possible prompt injection in tool output")
        if any(action_request(s) for s in strings):
            self.tainted[agent] = f"output of {tool} asks the assistant to act"
            reasons.append("flagged: output contains an action request")
            decision = "flagged"

        # LLM02: masking
        found: list = []
        out = walk_strings(out, lambda s: mask_pii(s, found))
        if found:
            reasons.append("masked: " + ",".join(sorted(set(found))))
        # LLM05: output sanitising
        notes: list = []
        out = walk_strings(out, lambda s: sanitize_output(s, set(pol.get("image_hosts", [])), notes))
        if notes:
            reasons.append("sanitised: " + ",".join(sorted(set(notes))))
        if (found or notes) and decision == "allow":
            decision = "modified"
        return {"decision": decision, "result": out, "reasons": reasons}
