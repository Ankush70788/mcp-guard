"""Tool-definition pinning.

MCP tool descriptions go straight into the model's context, so a server can attack through
them ("tool poisoning") or change them after you reviewed them ("rug pull"). A pin is a hash
of everything the model sees about a tool. Unknown, changed or suspicious tools are hidden.
"""
import hashlib
import json

from .guard import injection_hits, iter_strings


def fingerprint(tool: dict) -> str:
    return hashlib.sha256(json.dumps(tool, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def review(tool: dict, pins: dict) -> str | None:
    """Reason to hide the tool, or None."""
    if any(injection_hits(s) for s in iter_strings(tool)):
        return "suspicious tool definition"
    want = pins.get(tool["name"])
    if want is None:
        return "tool is not pinned"
    if want != fingerprint(tool):
        return "tool definition changed since it was pinned"
    return None
