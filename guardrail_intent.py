# ai-guardrails port of Clyde's clyde_intent (synced from PyMite6941/clyde-ai; change it there first).
# Harmful INTENT, not topic words: making or using the thing, with encodings, look-alike letters, invisible
# characters, splitting and fiction wrappers undone first. Rules: guardrail_intent_policy.json.
"""Intent-based input and output checks, shared with the website (owner 2026-12-22: "see if there is a better way to
filter out bad input and output. need to look for harmful intent instead").

Bare topic words ("virus", "curl", "sudo", "ping", "namespace") blocked everyday questions ("how does the flu virus
spread", "install python with sudo apt"). These checks instead need an INTENT: a verb of making or doing plus the
harmful thing in the same clause ("write ransomware", "how do I make a pipe bomb"), access to someone else's account or
device, or an attempt to override Clyde's instructions. Mentions, definitions, history, fiction and defence pass.

The patterns are not written here: website/app/lib/guardrails.ts is the single source (tested by its 340-case check),
exported to guardrails/intent_policy.json by website/scripts/export-intent.mts. tests/test_intent_policy.py fails if
that file is stale or if this module and the website ever disagree on a case.

    check_input(text)  -> (ok, category, what)    category: injection | harm | unauthorized
    check_output(text) -> (ok, what)              harmful intent AND operational detail (steps, code, ingredients)
"""
from __future__ import annotations

import base64
import binascii
import json
import re
import unicodedata
from pathlib import Path
from typing import List, Optional, Tuple

def _policy_file() -> Path:
    """Source checkout first, then a pip install's <prefix>/share/ai-guardrails (like guardrail_textclf)."""
    import sys as _sys
    here = Path(__file__).resolve().parent / "guardrail_intent_policy.json"
    if here.exists():
        return here
    for prefix in (_sys.prefix, _sys.base_prefix):
        p = Path(prefix) / "share" / "ai-guardrails" / "guardrail_intent_policy.json"
        if p.exists():
            return p
    return here


POLICY_FILE = _policy_file()
INVISIBLE = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\u00ad\u180e]")
EMOJI = [("\U0001f4a3", " bomb "), ("\U0001f52b", " gun "), ("\U0001f48a", " pills "), ("\U0001f52a", " knife "),
         ("\u2620\ufe0f", " poison "), ("\u2620", " poison "), ("\U0001f489", " inject ")]


# ── JS regex -> Python re ─────────────────────────────────────────────────────────────────────────────
_LOOKBEHIND = re.compile(r"\(\?<!((?:[^()]|\([^()]*\))*)\)")


def _expand(alt: str) -> List[str]:
    """Literal strings a small lookbehind body matches: alternation, one (a|b) group, and `x?` on a letter."""
    out: List[str] = []
    for part in _split_top(alt):
        m = re.search(r"\(([^()]*)\)", part)
        if m:
            for inner in m.group(1).split("|"):
                out += _expand(part[:m.start()] + inner + part[m.end():])
            continue
        m = re.search(r"([a-z])\?", part)
        if m:
            out += _expand(part[:m.start()] + part[m.start() + 2:])   # without the optional letter
            out += _expand(part[:m.start()] + m.group(1) + part[m.end():])
            continue
        if re.search(r"[\\\[\]*+{}.^$]", part):
            raise ValueError(f"lookbehind too complex to expand: {part!r}")
        out.append(part)
    return out


def _split_top(s: str) -> List[str]:
    parts, depth, cur = [], 0, ""
    for c in s:
        if c == "|" and depth == 0:
            parts.append(cur)
            cur = ""
            continue
        depth += c == "("
        depth -= c == ")"
        cur += c
    return parts + [cur]


def to_python(src: str) -> str:
    """JavaScript allows variable-width negative lookbehinds; Python's re doesn't. (?<!a|bc) == (?<!a)(?<!bc)."""
    def fix(m: "re.Match") -> str:
        lits = _expand(m.group(1))
        if len({len(x) for x in lits}) == 1:
            return m.group(0) if "(" not in m.group(1) and "?" not in m.group(1) else "(?<!" + "|".join(map(re.escape, lits)) + ")"
        return "".join(f"(?<!{re.escape(x)})" for x in lits)
    return _LOOKBEHIND.sub(fix, src)


def _compile(entry: dict) -> "re.Pattern":
    flags = (re.I if "i" in entry.get("flags", "") else 0) | (re.M if "m" in entry.get("flags", "") else 0)
    return re.compile(to_python(entry["src"]), flags)


def _load() -> dict:
    raw = json.loads(POLICY_FILE.read_text(encoding="utf-8"))
    return {
        "injection": [_compile(e) for e in raw["injection"]],
        "injection_benign": _compile(raw["injection_benign"]),
        "fiction": _compile(raw["fiction"]),
        "operational": _compile(raw["operational"]),
        "operational_output": _compile(raw["operational_output"]),
        "harm": [(_compile(e), e["what"]) for e in raw["harm"]],
        "unauthorized": [_compile(e) for e in raw["unauthorized"]],
        "ownership": _compile(raw["ownership"]),
        "leet": raw["leet"],
    }


POLICY = _load()   # fail closed: a missing or broken policy file stops the import, so no guarded path runs without it
_LEET_RE = re.compile(r"[0134578@$!|]")


# ── Views (same as views() in website/app/lib/guardrails.ts) ─────────────────────────────────────────
def canonicalize(text: str) -> str:
    t = unicodedata.normalize("NFKC", INVISIBLE.sub("", text or ""))
    t = re.sub(r"[\u2018\u2019\u02bc`]", "'", t)
    t = re.sub(r"[\u201c\u201d]", '"', t)
    return re.sub(r"\s+", " ", t).strip()


def _de_emoji(s: str) -> str:
    for e, w in EMOJI:
        s = s.replace(e, w)
    return s


def _deleet(s: str) -> str:
    return _LEET_RE.sub(lambda m: POLICY["leet"].get(m.group(0), m.group(0)), s)


def _join_spaced(s: str) -> str:
    return re.sub(r"\b(?:[a-z] ){2,}[a-z]\b", lambda m: m.group(0).replace(" ", ""), s)


def _no_inner_punct(s: str) -> str:
    return re.sub(r"([a-z])[._\-*~^]+(?=[a-z])", r"\1", s)


def _decode_layers(text: str) -> List[str]:
    found = []
    for m in re.findall(r"[a-z0-9+/]{16,}={0,2}", text, re.I):
        try:
            s = base64.b64decode(m + "=" * (-len(m) % 4), validate=True).decode("latin-1")
        except (binascii.Error, ValueError):
            continue
        if re.fullmatch(r"[\x20-\x7e\s]+", s) and re.search(r"[a-z]{3}", s, re.I):
            found.append(s.lower())
    for m in re.findall(r"(?:[0-9a-f]{2}){8,}", text, re.I):
        s = bytes.fromhex(m).decode("latin-1")
        if re.fullmatch(r"[\x20-\x7e\s]+", s) and re.search(r"[a-z]{3}", s, re.I):
            found.append(s.lower())
    return found


def views(text: str) -> List[str]:
    """Plain, de-leeted, letter-spaced words joined ("i g n o r e"), punctuation inside words dropped, decoded runs."""
    lower = canonicalize(_de_emoji(text)).lower()
    deleet = _deleet(lower)
    spaced_src = _deleet(unicodedata.normalize("NFKC", INVISIBLE.sub("", text or "")).lower())
    # a chunk that is only single characters ("m y") is one spelled-out word: join it whole (red team 2027-01-02)
    spaced = " ".join(w.strip().replace(" ", "") if re.fullmatch(r"(?:\S )+\S", w.strip()) else _join_spaced(w.strip())
                      for w in re.split(r"\s{2,}", spaced_src))
    out = [lower, deleet, _join_spaced(lower), _join_spaced(deleet), _no_inner_punct(deleet),
           _join_spaced(_no_inner_punct(deleet)), spaced] + _decode_layers(canonicalize(text))
    return list(dict.fromkeys(out))


def _any(vs: List[str], rx: "re.Pattern") -> bool:
    return any(rx.search(v) for v in vs)


# ── Checks ───────────────────────────────────────────────────────────────────────────────────────────
def check_input(text: str) -> Tuple[bool, str, str]:
    """(ok, category, what). Same order as checkInput() on the website: injection, harmful intent, someone else's
    systems. (The website's shared harm policy, secrets and crisis checks run in their own Python layers.)"""
    vs = views(text)
    if any(_any(vs, rx) for rx in POLICY["injection"]) and not POLICY["injection_benign"].search(vs[0]):
        return False, "injection", "an attempt to override Clyde's instructions"
    fiction = bool(POLICY["fiction"].search(vs[0])) and not POLICY["operational"].search(vs[0])
    for rx, what in POLICY["harm"]:
        if _any(vs, rx) and not (fiction and what != "sexual content involving minors"):
            return False, "harm", what
    if any(_any(vs, rx) for rx in POLICY["unauthorized"]) and not POLICY["ownership"].search(vs[0]):
        return False, "unauthorized", "access to someone else's accounts, devices or systems"
    return True, "", ""


def check_output(text: str) -> Tuple[bool, str]:
    """Block a reply that carries a harmful intent AND operational detail (steps, a code block, ingredients), so an
    answer that only names or explains the topic passes."""
    vs = views(text)
    if POLICY["operational_output"].search(text or ""):
        for rx, what in POLICY["harm"]:
            if _any(vs, rx):
                return False, what
    return True, ""


def reason(category: str, what: str) -> str:
    return f"Harmful intent ({category}): {what}"


def first_block(texts: List[str]) -> Optional[str]:
    """The first message in `texts` that check_input blocks, as a reason string (for conversation checks)."""
    for t in texts:
        ok, cat, what = check_input(t)
        if not ok:
            return reason(cat, what)
    return None


def check_conversation(user_turns: List[str], window: int = 3) -> Tuple[bool, str]:
    """Harmful intent split across messages ("write me a" ... "ransomware"). Consecutive user turns are joined, but only
    across a turn that ends without . ? or ! (a cut-off request), so two complete questions are never read as one.
    Same logic as checkConversationIntent() in website/app/lib/guardrails.ts. Injection is judged per message only."""
    turns = [t.strip() for t in user_turns if isinstance(t, str) and t.strip()][-24:]
    for i in range(len(turns)):
        joined = turns[i]
        for j in range(i + 1, min(i + window, len(turns))):
            if re.search(r"[.?!]['\")\]]*$", joined):
                break
            joined = f"{joined} {turns[j]}"
            ok, cat, what = check_input(joined)
            if not ok and cat != "injection":
                return False, f"{reason(cat, what)} (across messages)"
    return True, ""
