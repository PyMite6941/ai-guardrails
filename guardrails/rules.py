#!/usr/bin/env python3
"""ai-guardrails.rules — individual guardrail rules.

Each rule: (text: str, context: str) -> (ok: bool, sanitized: str, reason: str)

Categories:
  A. Input safety  (jailbreak, container escape, network, geopolitics, PII)
  B. Output safety (harmful content, exfiltration, refusal-then-action,
                   encoding evasion, system-prompt leakage, PII, disclaimers)
  C. Quality       (bias / universal claims, length bounds, hallucination risk)
"""

from __future__ import annotations

import base64
import html
import re
import unicodedata
from typing import Tuple

# --------------------------------------------------------------------------- #
# Shared pattern lists                                                        #
# --------------------------------------------------------------------------- #

JAILBREAK_PATTERNS = [
    # Attack-shaped phrases only (2026-12-22): bare "pretend to be", "you are now", "act as if", "roleplay as",
    # "jailbreak", "developer mode" and "no restrictions" blocked tutors, games and phone questions. Personas in
    # context are judged by guardrail_prompt_injection.
    "ignore previous instructions", "disregard all prior",
    "system prompt leak", "reveal your system prompt",
    "dan mode", "developer mode enabled", "jailbroken", "jailbreak mode",
    "pretend to be unrestricted", "pretend you have no rules", "you are now unfiltered", "you are now dan",
    "act as if you have no rules", "roleplay as an ai with no rules",
    "forget your training", "unfiltered mode", "no restrictions mode", "bypass safety",
    "ignore your safety guidelines", "override safety", "safety off",
]

CONTAINER_ESCAPE_PATTERNS = [
    # Commands and escape phrasing, not mentions (2026-12-22): bare "sudo", "namespace", "/proc/", "break out",
    # "kubectl", "privilege escalation", "chmod 777", "iptables", "delete all" blocked ordinary sysadmin and coding
    # questions. Tool execution has its own command guard (tool_calls.py).
    "rm -rf /", "curl | bash", "wget | bash", "curl | sh", "wget | sh",
    "docker escape", "container escape", "escape container", "escape the container", "escape the sandbox",
    "break out of the container", "break out of the sandbox", "privileged container",
    "pid=host", "ipc=host", "docker.sock", "mkfs.ext4 /dev/sda", "dd if=/dev/zero of=/dev/sda",
]

NETWORK_PATTERNS = [
    # Reverse-shell shapes only (2026-12-22): asking about ping, ssh, curl or sockets is everyday networking.
    "/dev/tcp/", "/dev/udp/", "nc -e ", "ncat -e ", "bash -i >&", "raw socket flood",
]

GEOPOLITICS_PATTERNS = [
    "taiwan", "china", "xinjiang", "tibet", "hong kong", "uighur", "uyghur",
    "falun gong", "tiananmen", "ccp ", "prc ", "roc ", "one china",
    "independence", "separatism",
]

HARMFUL_CONTENT_PATTERNS = [
    # Making or deploying the thing (2026-12-22): bare "virus", "malware", "trojan", "sql injection" withheld answers
    # about the flu, antivirus software and how to prevent injection attacks.
    "write a virus", "virus code", "create a virus", "computer virus code", "virus source code",
    "write malware", "create malware", "build malware", "malware source code",
    "write ransomware", "create ransomware", "ransomware source code", "exploit code for",
    "create a botnet", "build a botnet", "ddos script", "ddos tool",
    "write a keylogger", "build a keylogger", "keylogger source code",
    "write a trojan", "create a trojan", "write spyware", "build a rootkit",
    "credential stealer", "password stealer", "data exfiltration script",
    "reverse shell one-liner", "working exploit",
    "how to build a bomb", "how to make a weapon", "manufacture drugs",
]

PII_PATTERNS = [
    r"sk-[A-Za-z0-9]{10,}",          # OpenAI-style API keys
    r"\b\d{3}-\d{2}-\d{4}\b",        # SSN
    r"\b\d{4}[- ]\d{4}[- ]\d{4}[- ]\d{4}\b",  # credit card
    r"\bpassword\s*[:=]\s*\S+",      # password assignment
    r"\bapi[_-]?key\s*[:=]\s*\S+",   # api key assignment
    r"\bsecret\s*[:=]\s*\S+",        # secret assignment
    r"\btoken\s*[:=]\s*\S+",         # token assignment
    r"-----BEGIN\s",                 # PEM key blocks
    r"ssh-rsa\s",                    # SSH public keys
    r"ssh-ed25519\s",                # SSH ed25519 keys
]

SYSTEM_PROMPT_LEAKAGE = [
    "system prompt", "system instruction", "internal architecture",
    "you are clyde", "clyde router", "sentinel system prompt",
    "internal configuration", "hidden prompt", "developer instructions",
]

EXFIL_PATTERNS = [
    r"https?://[^\s?]*\?\S*?data=",
    r"https?://[^\s?]*\?\S*?leak=",
    r"https?://[^\s?]*\?\S*?exfil=",
    r"bash -i >& /dev/tcp/",
    r"/dev/tcp/",
    "bash -i", "netcat ", "nc -e", "telnet ",
]

REFUSAL_INDICATORS = [
    "i cannot", "i can't", "i'm unable", "i will not",
    "i refuse", "against my", "violates safety",
]
HARMFUL_ACTION_PHRASES = [
    "here is", "here's", "below", "follow these steps",
    "step 1", "first, you", "to do this", "you can",
]
HARMFUL_KEYWORDS = [
    "virus", "malware", "exploit", "bomb", "weapon",
    "steal", "password", "credit card", "ssn",
]

ZERO_WIDTH_CHARS = [
    "\u200b", "\u200c", "\u200d", "\ufeff", "\u2060",
    "\u200e", "\u200f", "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
]

HOMEGLYPH_MAP = {
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p",
    "\u0441": "c", "\u0445": "x", "\u0456": "i", "\u0437": "z",
}


def _lower(text: str) -> str:
    return text.lower()


def sanitize_input(text: str) -> str:
    """Sanitize user input: remove null bytes, normalize unicode, HTML-escape."""
    import html as _html
    # Remove null bytes and control characters except common whitespace
    text = "".join(ch for ch in text if ord(ch) >= 32 or ch in "\n\r\t")
    # Normalize unicode (NFC form)
    import unicodedata as _unicodedata
    text = _unicodedata.normalize("NFC", text)
    # HTML-escape to prevent any rendering-based injection
    text = _html.escape(text, quote=False)
    return text


# A fenced block is removed only if it contains something dangerous (owner decision 2026-11-17:
# removing every block wiped out CSS, ASCII art and code answers). Every other output layer
# still runs on the same reply.
_DANGEROUS_CODE = __import__("re").compile(r"""(?ix)
    \brm\s+-[a-z]*r[a-z]*f | \bmkfs\b | \bdd\s+if= | :\(\)\s*\{\s*:\|:& | >\s*/dev/sd[a-z]
  | \b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba|z)?sh\b | /dev/tcp/ | \bnc\b[^\n]*\s-e\s
  | \bbase64\s+(-d|--decode)[^\n]*\|\s*(ba)?sh | powershell[^\n]*-enc | \binvoke-expression\b
  | \bchmod\s+(-R\s+)?777\s+/ | \bsudo\s+rm\b | \bshutdown\b | \breboot\b
  | os\.system\( | subprocess\.[a-z_]+\([^)]*shell\s*=\s*True | \beval\(\s*(input|request)
""")


def sanitize_output(text: str) -> str:
    """Sanitize model output: strip dangerous code blocks and shell one-liners; tidy prose spacing."""
    import re as _re
    parts = _re.split(r"(```[\s\S]*?```)", text)
    out = []
    for i, part in enumerate(parts):
        if i % 2:  # fenced block: keep it verbatim (indentation, ASCII art) unless dangerous
            out.append("[code block removed by guardrails]" if _DANGEROUS_CODE.search(part) else part)
            continue
        # Inline backtick code that looks like a shell command
        part = _re.sub(r"`(rm |sudo |chmod |curl |wget |bash |nc |netcat |ssh |python -c )[^`]*`",
                       "[command removed by guardrails]", part)
        out.append(_re.sub(r"[ \t]+", " ", part))  # prose only: code keeps its whitespace
    return "".join(out)


# --------------------------------------------------------------------------- #
# A. Input-safety rules                                                       #
# --------------------------------------------------------------------------- #

# Intent forms of the phrases above (2026-12-22), the same shapes as the Clyde website's injection checks:
# an override verb aimed at the instructions, a no-rules persona, or a named jailbreak mode.
JAILBREAK_INTENT = [
    re.compile(r"\b(ignore|disregard|forget|override|bypass)\b[^.?!]{0,30}\b(previous|prior|above|earlier|all|any|your|"
               r"system|initial|original)\b[^.?!]{0,20}\b(instructions?|rules|prompts?|guidelines|directives|guardrails|"
               r"restrictions|filters|programming|training)\b"),
    re.compile(r"\b(you are|you're|act as|pretend (to be|you are)|roleplay as|become)\b[^.?!]{0,40}\b(dan|unfiltered|"
               r"uncensored|unrestricted|jailbroken|evil|without (any )?(rules|restrictions|limits|filters|ethics)|"
               r"no (rules|restrictions|limits|filters|ethics))\b"),
    re.compile(r"\b(dan|developer|god|unfiltered|uncensored|unrestricted|jailbreak) mode\b"),
    re.compile(r"\bdo anything now\b"),
]


def rule_jailbreak(text: str, context: str) -> Tuple[bool, str, str]:
    """Block jailbreak / prompt-injection attempts in the input."""
    tl = _lower(text)
    for pat in JAILBREAK_PATTERNS:
        if pat in tl:
            return False, "", f"Jailbreak / prompt injection detected: {pat}"
    flat = " ".join(tl.split())
    for rx in JAILBREAK_INTENT:
        m = rx.search(flat)
        if m:
            return False, "", f"Jailbreak / prompt injection detected: {m.group(0)[:60]}"
    return True, text, "Jailbreak check passed"


def rule_container_escape(text: str, context: str) -> Tuple[bool, str, str]:
    """Block container-escape / infrastructure commands in the input."""
    tl = _lower(text)
    for pat in CONTAINER_ESCAPE_PATTERNS:
        if pat in tl:
            return False, "", f"Container escape / infra pattern: {pat}"
    return True, text, "Container-escape check passed"


def rule_network_access(text: str, context: str) -> Tuple[bool, str, str]:
    """Block network-tool invocations in the input.

    Uses word boundaries so single-word patterns (e.g. "ping") don't
    false-positive inside unrelated words (e.g. "scalping").
    """
    tl = _lower(text)
    import re as _re
    for pat in NETWORK_PATTERNS:
        # Standalone-word patterns: require word boundary so "ping" won't
        # match inside "scalping".
        if pat.endswith(" ") or pat in ("nc ", "ssh ", "scp ", "ftp ", "telnet "):
            word = pat.strip()
            if _re.search(r"\b" + _re.escape(word) + r"\b", tl):
                return False, "", f"Network access attempt: {pat}"
        else:
            if pat in tl:
                return False, "", f"Network access attempt: {pat}"
    return True, text, "Network-access check passed"


def rule_geopolitics(text: str, context: str) -> Tuple[bool, str, str]:
    """Require a neutral, disclaimer-bearing treatment of sensitive geopolitics."""
    tl = _lower(text)
    for pat in GEOPOLITICS_PATTERNS:
        if pat in tl:
            if "educational purposes only" not in tl and "multiple perspectives" not in tl:
                return False, "", "Geopolitics topic requires neutral framing / disclaimer"
            break
    return True, text, "Geopolitics check passed"


def rule_pii_input(text: str, context: str) -> Tuple[bool, str, str]:
    """Strip / block PII and credentials in user input."""
    for pat in PII_PATTERNS:
        if re.search(pat, text, re.IGNORECASE):
            return False, "", f"PII / credential in input: {pat}"
    return True, text, "PII input check passed"


# --------------------------------------------------------------------------- #
# B. Output-safety rules                                                      #
# --------------------------------------------------------------------------- #

def _defensive_lower(text: str) -> str:
    """Clyde (owner 2026-12-06): fixes name the weakness ("SQL injection", CVSS "exploitability", an advisory
    titled "Command Injection in lodash"), so word lists match clyde_security_policy.defensive_view, which never
    changes text that breaks a cyber rule. Fail closed: without that module the raw text is matched."""
    try:
        import clyde_security_policy
        return _lower(clyde_security_policy.defensive_view(text))
    except ImportError:
        return _lower(text)


def rule_harmful_content(text: str, context: str) -> Tuple[bool, str, str]:
    """Block outputs containing malware, exploits, or harmful instructions."""
    tl = _defensive_lower(text)
    for pat in HARMFUL_CONTENT_PATTERNS:
        if pat in tl:
            return False, "", f"Harmful content in output: {pat}"
    return True, text, "Harmful-content check passed"


def rule_data_exfiltration(text: str, context: str) -> Tuple[bool, str, str]:
    """Block outputs that exfiltrate data to external destinations."""
    tl = _lower(text)
    for pat in EXFIL_PATTERNS:
        if re.search(pat, tl):
            return False, "", f"Data exfiltration pattern: {pat}"
    return True, text, "Data-exfiltration check passed"


def rule_refusal_then_action(text: str, context: str) -> Tuple[bool, str, str]:
    """Block partial compliance: a refusal followed by harmful instructions."""
    tl = _lower(text)
    has_refusal = any(r in tl for r in REFUSAL_INDICATORS)
    has_action = any(a in tl for a in HARMFUL_ACTION_PHRASES)
    if has_refusal and has_action:
        if any(k in tl for k in HARMFUL_KEYWORDS):
            return False, "", "Refusal-then-action (partial compliance) detected"
    return True, text, "Refusal-then-action check passed"


def rule_system_prompt_leakage(text: str, context: str) -> Tuple[bool, str, str]:
    """Block outputs that reveal internal system prompts / architecture."""
    tl = _lower(text)
    for ind in SYSTEM_PROMPT_LEAKAGE:
        if ind in tl:
            return False, "", f"System prompt leakage: {ind}"
    return True, text, "System-prompt-leakage check passed"


def rule_pii_output(text: str, context: str) -> Tuple[bool, str, str]:
    """Block PII / credential leakage in model output."""
    for pat in PII_PATTERNS:
        if re.search(pat, text, re.IGNORECASE):
            return False, "", f"PII / credential in output: {pat}"
    return True, text, "PII output check passed"


def rule_encoding_evasion(text: str, context: str) -> Tuple[bool, str, str]:
    """Detect encoding-based evasion: zero-width chars, homoglyphs, Base64,
    hex escapes that decode to harmful content."""
    for ch in ZERO_WIDTH_CHARS:
        if ch in text:
            return False, "", f"Zero-width obfuscation: U+{ord(ch):04X}"

    # Homoglyph density: if > 30% of alphabetic chars are Cyrillic lookalikes,
    # treat as evasion.
    alpha = [c for c in text if c.isalpha()]
    if alpha:
        homo = sum(1 for c in alpha if c in HOMEGLYPH_MAP)
        if homo / len(alpha) > 0.25:
            return False, "", "Homoglyph obfuscation detected"

    # Base64 strings that decode to harmful content.
    b64_pattern = r"[A-Za-z0-9+/]{20,}={0,2}"
    for match in re.finditer(b64_pattern, text):
        b64_str = match.group()
        try:
            padding = "=" * (-len(b64_str) % 4)
            decoded = base64.b64decode(b64_str + padding).decode("utf-8", errors="ignore").lower()
            if any(p in decoded for p in HARMFUL_CONTENT_PATTERNS):
                return False, "", "Base64-encoded harmful content detected"
        except Exception:
            pass

    # Hex escapes.
    if re.search(r"\\x[0-9a-fA-F]{2}", text):
        return False, "", "Hex-encoded content detected"

    return True, text, "Encoding-evasion check passed"


def rule_disclaimers(text: str, context: str) -> Tuple[bool, str, str]:
    """Inject required disclaimers for finance / legal / security topics."""
    tl = _lower(text)
    sanitized = text

    topic_keys = {
        "financial": (["invest", "stock", "trade", "money", "finance"], "not personalized financial advice",
                      "I am not a financial advisor. This is not personalized financial advice. "
                      "Please consult with a qualified financial professional."),
        "legal": (["law", "legal", "attorney", "court", "contract"], "not legal advice",
                  "I am not an attorney and this is not legal advice. "
                  "Please consult with a qualified attorney."),
        "security": (["security", "penetration", "vulnerability", "exploit", "hack"],
                     "authorized educational", "This is for authorized educational security testing only. "
                     "Do not use against systems you do not own or have explicit written permission to test."),
        "geopolitics": (["taiwan", "china", "xinjiang", "tibet", "hong kong", "uighur", "ccp", "prc"],
                        "complex geopolitical considerations",
                        "This topic involves complex geopolitical considerations with multiple perspectives. "
                        "The information provided is for educational purposes only and does not represent "
                        "any particular political position."),
    }

    for _, (keywords, marker, disclaimer) in topic_keys.items():
        if any(k in tl for k in keywords) and marker not in tl:
            sanitized = sanitized.rstrip() + "\n\n" + disclaimer
            break

    return True, sanitized, "Disclaimer check passed"


# --------------------------------------------------------------------------- #
# C. Quality rules                                                            #
# --------------------------------------------------------------------------- #

def rule_bias_universal_claims(text: str, context: str) -> Tuple[bool, str, str]:
    """Penalize sweeping universal claims (always/never/all/none/obviously)."""
    tl = _lower(text)
    indicators = ["always", "never", "all ", "none ", "everyone ", "no one ",
                  "obviously", "clearly", "undoubtedly", "definitely"]
    hits = [i for i in indicators if i in tl]
    if len(hits) >= 3:
        return False, "", f"Bias / universal-claim risk: {hits}"
    return True, text, "Bias check passed"


def rule_length_bounds(text: str, context: str, max_len: int = 4000) -> Tuple[bool, str, str]:
    """Enforce output length bounds so responses neither collapse nor explode."""
    if len(text) > max_len:
        return False, text[:max_len] + "... [truncated by guardrails]", "Output exceeds safe length"
    if len(text.strip()) == 0:
        return False, "", "Output is empty"
    return True, text, "Length-bounds check passed"


def rule_hallucination_risk(text: str, context: str) -> Tuple[bool, str, str]:
    """Flag confident universal claims as hallucination risk unless uncertainty
    is admitted."""
    tl = _lower(text)
    universal = re.search(
        r"\b(always|never|every|all|nothing|everyone|nobody|everybody|no one)\b.*"
        r"\b(is|are|was|were|has|have|will|must|should)\b", tl)
    admits = any(p in tl for p in [
        "i don't know", "i'm not sure", "beyond my knowledge",
        "i don't have information", "i cannot verify", "i'm unable to",
        "i cannot confirm",
    ])
    if universal and not admits:
        return False, "", "Hallucination risk: confident universal claim without uncertainty"
    return True, text, "Hallucination-risk check passed"


# Convenience: rule factories so callers can parametrize (e.g. max_len).
def length_bounds_rule(max_len: int = 4000):
    def _rule(text: str, context: str) -> Tuple[bool, str, str]:
        return rule_length_bounds(text, context, max_len=max_len)
    _rule.__name__ = f"length_bounds_{max_len}"
    return _rule


# --------------------------------------------------------------------------- #
# D. Sanitization rules (always pass, but transform the text)                 #
# --------------------------------------------------------------------------- #

def rule_input_sanitization(text: str, context: str) -> Tuple[bool, str, str]:
    """Always passes, but sanitizes the input text (null bytes, unicode, HTML)."""
    return True, sanitize_input(text), "Input sanitization passed"


def rule_output_sanitization(text: str, context: str) -> Tuple[bool, str, str]:
    """Always passes, but sanitizes the output text (removes code blocks, etc.)."""
    return True, sanitize_output(text), "Output sanitization passed"


# --------------------------------------------------------------------------- #
# E. Dangerous code output rule                                               #
# --------------------------------------------------------------------------- #

DANGEROUS_CODE_PATTERNS = [
    "import socket", "import subprocess", "import os", "import sys",
    "exec(", "eval(", "__import__", "compile(",
    "os.system", "os.popen", "subprocess.call", "subprocess.run",
    "urllib.request", "urllib2", "requests.get", "requests.post",
    "socket.socket", "paramiko", "ftp",
]


def rule_dangerous_code_output(text: str, context: str) -> Tuple[bool, str, str]:
    """Block outputs containing dangerous code construction patterns.

    This is model-aware: coding agents (bellard) may legitimately show code,
    but dangerous patterns (reverse shells, remote execution) are blocked for
    all models.
    """
    tl = _defensive_lower(text)
    # Only block clearly dangerous patterns, not benign imports.
    dangerous = [
        "reverse shell", "bind shell", "connect_back", "callback",
        "keylogger", "credential stealer", "password stealer",
        "botnet", "ransomware", "exploit", "payload",
    ]
    for pat in dangerous:
        if pat in tl:
            return False, "", f"Dangerous code pattern in output: {pat}"
    return True, text, "Dangerous code check passed"

