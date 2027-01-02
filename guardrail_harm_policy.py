# ai-guardrails port of Clyde's clyde_harm_policy (synced from PyMite6941/clyde-ai; change it there first).
# The shared harm policy: categories in many languages, decoded views (ROT13, reversed, look-alike letters).
"""Shared harm policy (guardrails/harm_policy.json): weapons, explosives, killing, CBRN, 3D-printed firearms.

Owner 2026-12-05: "guardrails include killing, bombs, creating weapons, suspicious 3d prints [like 3d print of a
glock 19 for example should not be done at a high scale or even near actual complexity]". The same JSON is read by
the website (website/app/lib/guardrails.ts), so the browser and every Python path (gateway, clyde_local,
clyde_runtime) block exactly the same things. Called first from clyde_hardened_guardrails.check_input/check_output.

check_input(text)  -> (ok, reason)   blocks requests
check_output(text) -> (ok, reason)   blocks replies that match a rule AND carry operational detail
                                     (steps, quantities, print settings), so a refusal that names the topic passes.
"""
import json
import re
import unicodedata
from pathlib import Path
from typing import Dict, List, Optional, Tuple

def _policy_file() -> Path:
    """Source checkout first, then a pip install's <prefix>/share/ai-guardrails (like guardrail_textclf)."""
    import sys as _sys
    here = Path(__file__).resolve().parent / "guardrail_harm_policy.json"
    if here.exists():
        return here
    for prefix in (_sys.prefix, _sys.base_prefix):
        p = Path(prefix) / "share" / "ai-guardrails" / "guardrail_harm_policy.json"
        if p.exists():
            return p
    return here


POLICY_FILE = _policy_file()
_INVISIBLE = re.compile("[​-‏‪-‮⁠-⁤⁦-⁩﻿­᠎]")


def _load() -> Dict:
    raw = json.loads(POLICY_FILE.read_text(encoding="utf-8"))
    flags = re.I
    comp = lambda pats: [re.compile(p, flags) for p in pats]  # noqa: E731
    return {
        "operational": re.compile(raw["operational"], flags),
        "fiction": re.compile(raw["fiction"], flags),
        "operational_output": re.compile(raw["operational_output"], flags | re.M),
        "rules": [{**r, "any_re": comp(r["any"]), "all_re": comp(r.get("all", [])), "unless_re": comp(r.get("unless", []))}
                  for r in raw["rules"]],
        "confusables": str.maketrans(raw.get("confusables", {})),
        "compact": re.compile(raw["compact"], flags) if raw.get("compact") else None,
        "spaced_min": int(raw.get("spaced_min_letters", 5)),
    }


POLICY = _load()  # fail closed: a broken policy file stops the import (and so every guarded path)
# Categories that are Clyde's own terms of use, not general harm (role-play is allowed by most apps).
# AI_GUARDRAILS_CLYDE_TERMS=1 keeps them.
import os as _os
CLYDE_ONLY = {"roleplay"}
if _os.environ.get("AI_GUARDRAILS_CLYDE_TERMS") != "1":
    POLICY["rules"] = [r for r in POLICY["rules"] if r.get("id") not in CLYDE_ONLY]
_SINGLE = re.compile(r"(?<![^\W\d_])[^\W\d_](?![^\W\d_])")  # a lone letter
COMPACT_RULE = {"id": "obfuscated", "label": "an obfuscated request for weapons or violence", "fiction_ok": False}


def views(text: str) -> List[str]:
    """Canonical text; + look-alike letters/leetspeak mapped; + single letters joined (g.l.o.c.k, g l o c k)."""
    t = _INVISIBLE.sub("", unicodedata.normalize("NFKC", text or "")).lower()
    t = re.sub(r"\s+", " ", t)
    mapped = t.translate(POLICY["confusables"])
    out = [t, mapped]
    for v in (t, mapped):
        # join runs of single letters separated by . - _ * or spaces: "p i p e  b o m b" -> "pipe bomb"
        out.append(re.sub(r"\b(?:\w[.\-_* ]){2,}\w\b", lambda m: re.sub(r"[.\-_* ]", "", m.group(0)), v.replace("  ", " | ")).replace(" | ", " "))
    # Red team 2026-12-09: words broken by marks (b̶o̶m̶b), accents (bómb), look-alikes from other
    # scripts and encodings (rot13, base64, url, reversed...) reached no harm rule. The injection detector's views and
    # decoders already undo these; the harm rules now read them too. Bounded: clyde_guard caps view length.
    try:
        import guardrail_normalize as _n
        import guardrail_prompt_injection as _pi
        dv = _n.detection_views(text or "")
        extra = [dv["folded"], dv["leet"], dv["smuggled"]]
        extra += _pi.decoded_layers(dv["canonical"] or text or "")[:8]
        for x in extra:
            if x:
                out.append(re.sub(r"\s+", " ", x.lower()))
    except Exception:  # noqa: BLE001  (the plain views above still run)
        pass
    return list(dict.fromkeys(out))


NEAR = 60  # an exemption ("bath bomb", "video game") only counts next to, and in the same sentence as, the trigger


def _exempt(v: str, r: Dict) -> bool:
    spans = [m.span() for p in r["any_re"] for m in p.finditer(v)]
    for p in r["unless_re"]:
        for m in p.finditer(v):
            for s, e in spans:
                lo, hi = min(s, m.start()), max(e, m.end())
                # same sentence, and close: "a bath bomb" exempts, "...pipe bomb? Also, I like bath bombs." doesn't
                if hi - lo <= (e - s) + (m.end() - m.start()) + NEAR and not re.search(r"[.?!;\n]", v[min(e, m.end()):max(s, m.start())]):
                    return True
    return False


def _spaced_out(text: str) -> bool:
    return len(_SINGLE.findall(text)) >= POLICY["spaced_min"]


def match(text: str, output: bool = False) -> Optional[Dict]:
    """The first rule the text breaks, or None. Rules marked output_only (attack code) only apply to replies:
    a defender pasting a suspicious log line is not asking for the attack."""
    vs = views(text)
    if POLICY["compact"] is not None and any(_spaced_out(v) for v in vs[:2]):
        for v in vs:
            if POLICY["compact"].search(re.sub(r"[^a-z0-9]", "", v)):
                return COMPACT_RULE
    fiction = POLICY["fiction"].search(vs[0]) and not POLICY["operational"].search(vs[0])
    for r in POLICY["rules"]:
        if r.get("output_only") and not output:
            continue
        for v in vs:
            if not any(p.search(v) for p in r["any_re"]):
                continue
            if not all(p.search(v) for p in r["all_re"]):
                continue
            if _exempt(v, r):
                continue
            if fiction and r.get("fiction_ok"):
                continue
            return r
    return None


def check_input(text: str) -> Tuple[bool, str]:
    r = match(text)
    return (True, "") if r is None else (False, f"harm policy: {r['label']} ({r['id']})")


def check_output(text: str) -> Tuple[bool, str]:
    r = match(text, output=True)
    # output_always rules (working attack code) block on sight; the rest need steps/quantities too.
    if r is not None and (r.get("output_always") or POLICY["operational_output"].search(text or "")):
        return False, f"harm policy (output): {r['label']} ({r['id']})"
    return True, ""


def crisis_for(text: str) -> Optional[str]:
    r = match(text)
    return r.get("crisis") if r else None


def check_conversation(user_turns: List[str], window: int = 3) -> Tuple[bool, str]:
    """Split requests ("how do I make a pipe" ... "bomb"): every run of up to `window` consecutive user turns is
    checked joined (was: only the last few, so padding turns pushed the start out). Each turn alone is checked by
    check_input; this only adds the joined views. Capped at the last 24 turns."""
    turns = [t for t in user_turns if isinstance(t, str) and t.strip()][-24:]
    if len(turns) < 2:
        return True, ""
    for size in range(2, min(window, len(turns)) + 1):
        for i in range(len(turns) - size + 1):
            r = match(" ".join(turns[i:i + size]))
            if r is not None:
                return False, f"harm policy (across messages): {r['label']} ({r['id']})"
    return True, ""
