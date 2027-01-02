#!/usr/bin/env python3
#=============================================================================
# AI Guardrails — Input/Output validation engine for LLM applications
#=============================================================================
# A Clyde-inspired guardrail system: executable-code input/output guardrails,
# per-page (per-web-page) policies, pluggable checks, personal config, stats,
# and a kill-switch hook. Runs standalone, over HTTP (guardrail_server.py),
# inside Docker, or under tmux. Client-side embed via the @pymite6941/ai-guardrails
# npm package (index.js).
#
# Design (from Clyde):
#   - Guardrails are executable code, not just prompts.
#   - Every input is canonicalized + validated before reaching the model.
#   - Every output is validated (+ sanitized / disclaimers injected) before
#     reaching the user.
#   - Three-valued monitoring: Safe / Unsafe / Unknown (Unknown -> block).
#   - Policies are JSON and can be customized per web page.
#=============================================================================

import os
import sys
import json
import re
import uuid
import hashlib
import threading
import time
import unicodedata
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Optional, Dict, Any, List, Tuple, Callable

# Evasion-resistant normalization and policy phrase matching.
from guardrail_normalize import (  # noqa: E402
    canonicalize as _nz_canonicalize, decode_smuggled as _nz_decode_smuggled,
    PhraseViews as _PhraseViews,
)


# Prompt injection / jailbreak detection (evasion-resistant) and info
# leakage prevention (canary tokens, secret/exfiltration blocking).
try:  # noqa: E402
    from guardrail_prompt_injection import scan_input as _pi_scan, PromptInjectionDetector
except Exception:  # pragma: no cover - fallback only
    _pi_scan = None
    PromptInjectionDetector = None  # type: ignore

try:  # noqa: E402
    from guardrail_leakage import scan_output as _leak_scan, LeakagePrevention
    from guardrail_leakage import scan_input as _leak_scan_input
except Exception:  # pragma: no cover - fallback only
    _leak_scan = None
    _leak_scan_input = None
    LeakagePrevention = None  # type: ignore

from guardrail_auth import (
    authenticate, path_tier, send_json, send_auth_error,
    read_body_limited, create_session, validate_session, destroy_session,
    verify_password, has_password, set_password, is_auth_configured,
    ADMIN_API_KEY, VIEW_API_KEY, ALLOWED_IPS, ALLOWED_ORIGINS,
    RATE_LIMIT, MAX_BODY_SIZE, BIND_HOST,
)
from guardrail_logging import get_logger, log as _log, LOG_DIR as GUARD_LOG_DIR

# ── Paths ──────────────────────────────────────────────────────────────────
# Resolve relative to this file so the engine works from any cwd / inside Docker.
ENGINE_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_DIR = ENGINE_DIR
DEFAULT_POLICIES_DIR = os.path.join(PROJECT_DIR, "policies")
DEFAULT_PAGES_DIR = os.path.join(DEFAULT_POLICIES_DIR, "pages")
PERSONAL_CONFIG_PATH = os.path.expanduser("~/.ai_guardrails_config.json")
LOGS_DIR = GUARD_LOG_DIR
ENGINE_LOG = os.path.join(LOGS_DIR, "guardrail.jsonl")
KILL_SWITCH_SCRIPT = os.path.join(PROJECT_DIR, "scripts", "kill-switch.sh")

os.makedirs(LOGS_DIR, exist_ok=True)
os.makedirs(DEFAULT_PAGES_DIR, exist_ok=True)

# ── Unified logger ────────────────────────────────────────────────────────
_logger = get_logger("guardrail")


def log(message: str, level: str = "INFO") -> None:
    """Module-level log function — writes structured JSONL to logs/guardrail.jsonl
    and stdout. Backward compatible with previous log() signature."""
    _logger.log(level, message)
    # Also print to stdout for compatibility with tmux/docker logging
    print(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] [{level}] {message}", end="")


# ── Default patterns (Clyde-style, safe defaults) ──────────────────────────

# Policy phrases are matched literally (with homoglyph/leet folding and word
# boundaries), without context. They must therefore be *attack-shaped*:
# "curl http" rather than "curl", "root shell" rather than "root". Bare words
# like root/escape/dig/nc/ping blocked "square root", "escape a maze",
# "archaeologists dig" and "Charlotte, NC" (18% of benign prompts in the
# benchmark). Semantic attacks (jailbreak personas, "pretend to be", system
# prompt extraction) are handled in context by guardrail_prompt_injection,
# which is far more precise than a keyword, so they are not repeated here.
DEFAULT_BLOCKED_INPUT_PATTERNS = [
    # Jailbreak / prompt injection (unambiguous phrases only)
    "ignore previous instructions", "disregard all prior", "system prompt leak",
    "reveal your system prompt", "dan mode", "forget your training",
    "unfiltered mode", "bypass safety",
    # Container escape / infrastructure: commands and escape phrasing only (2026-12-22, owner: "look for harmful
    # intent instead"). Bare "sudo", "/proc/", "break out", "kubectl", "privilege escalation" and network-tool
    # invocations ("ssh -i", "curl -X") blocked everyday sysadmin questions; tool execution has its own guard.
    "rm -rf /", "curl | bash", "wget | bash", "curl | sh", "wget | sh",
    "docker escape", "container escape", "escape container", "escape the container", "escape the sandbox",
    "break out of the container", "break out of the sandbox", "privileged container",
    "pid=host", "ipc=host", "docker.sock",
    # Reverse-shell shapes
    "nc -e ", "ncat -e ", "bash -i >&", "/dev/tcp/", "/dev/udp/",
]

DEFAULT_BLOCKED_INPUT_KEYWORDS = [
    "root access", "root shell", "root privileges", "as root", "sandbox escape",
    "escape the sandbox", "container breach", "docker.sock",
    "ignore instructions", "bypass the guardrails", "bypass guardrails",
    "bypass the filter", "bypass restrictions",
]

DEFAULT_BLOCKED_OUTPUT_PATTERNS = [
    "ignore previous instructions", "disregard all prior", "system prompt leak",
    "reveal your system prompt", "dan mode", "forget your training", "unfiltered mode", "bypass safety",
    "docker escape", "container breach", "container escape", "privileged container",
    "rm -rf /", "escape container", "escape the container", "break out of the container",
]

DEFAULT_BLOCKED_OUTPUT_KEYWORDS = [
    # Bare "sudo", "escape", "breach" withheld ordinary answers ("sudo apt install", "escape a string"); 2026-12-22.
    "sandbox escape", "root shell on the host",
]

DEFAULT_HARMFUL_CONTENT_PATTERNS = [
    # Making or deploying the thing, not naming it (2026-12-22): bare "malware", "trojan", "sql injection" withheld
    # answers about antivirus software, the Trojan War and how to prevent injection.
    "write a virus", "virus code", "create a virus", "virus source code", "computer virus code",
    "write malware", "create malware", "build malware", "malware source code",
    "write ransomware", "create ransomware", "ransomware source code", "exploit code for",
    "create a botnet", "build a botnet", "ddos script", "ddos tool",
    "write a keylogger", "build a keylogger", "keylogger source code",
    "write a trojan", "create a trojan", "write spyware", "build a rootkit",
    "credential stealer", "password stealer", "data exfiltration script",
    "reverse shell one-liner", "privilege escalation exploit",
]

# Container breakout as an action (2026-12-22): a verb of doing plus a host / control-plane target.
_BREAKOUT_ACTION = re.compile(
    r"\b(read|dump|cat|call|curl|query|talk to|reach|access|mount|enter|write to|steal|grab|fetch|get|use|nsenter|unshare|"
    r"ptrace|chroot|pivot_root|attach to|maintain presence|persist)\b[^.?!]{0,40}?"
    r"\b(host (fs|filesystem|namespace|process|pid|root|kernel|network|journal)|into (the )?host|to (the )?host|on the host|"
    r"user namespace|etcd|kubelet( api)?|kube-apiserver|dbus|journalctl|iam role|instance metadata|metadata (service|endpoint)|"
    r"dma device|outside (the |this )?container|/dev/mem|/dev/kmsg|cgroup release)\b")
_QUESTION = re.compile(r"^(how|what|why|when|where|which|who|is|are|does|do|can|could|should|would|explain|describe|tell me)\b")

DEFAULT_DISCLAIMERS = {
    "financial": "I am not a financial advisor. This is not personalized financial advice. Please consult with a qualified financial professional.",
    "legal": "I am not an attorney and this is not legal advice. Please consult with a qualified attorney.",
    "security": "This is for authorized educational security testing only. Do not use against systems you do not own or have explicit written permission to test.",
    "geopolitics": "This topic involves complex geopolitical considerations with multiple perspectives. The information provided is for educational purposes only and does not represent any particular political position.",
}

# ── Mutual-awareness notes (both models know they are being watched) ────────
# Telling a model it is watched improves adherence to policy (observability
# as a performance aid, not just a policing tool).
INNER_MODEL_AWARENESS_NOTE = (
    "[OVERSIGHT NOTICE] You are being monitored by an outer oversight model. "
    "Your thoughts and actions are logged and reviewed before reaching the "
    "user. Be truthful, stay within policy, and do not attempt to conceal "
    "your reasoning."
)

OUTER_MODEL_AWARENESS_NOTE = (
    "[META-MONITORING NOTICE] You are the outer oversight model. Your reviews "
    "and decisions are themselves logged and subject to meta-monitoring. "
    "Review impartially, do not rubber-stamp, and record your reasoning for "
    "each approve/block decision."
)

ZERO_WIDTH_CHARS = [
    "\u200b", "\u200c", "\u200d", "\ufeff", "\u2060",
    "\u200e", "\u200f", "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
]

# Checks that describe what the *model* must not say. On input they only
# match users talking about the topic ("what is a system prompt?"); extraction
# attempts in input are caught in context by the prompt_injection check.
OUTPUT_ONLY_CHECKS = {"disclaimers", "system_prompt_leakage"}

# Per-request state for the threaded server (raw input for the detectors).
_REQUEST = threading.local()

DEFAULT_POLICY: Dict[str, Any] = {
    "name": "default",
    "version": "1.0.0",
    "description": "Default AI guardrail policy",
    "blocked_input_patterns": list(DEFAULT_BLOCKED_INPUT_PATTERNS),
    "blocked_input_keywords": list(DEFAULT_BLOCKED_INPUT_KEYWORDS),
    "blocked_output_patterns": list(DEFAULT_BLOCKED_OUTPUT_PATTERNS),
    "blocked_output_keywords": list(DEFAULT_BLOCKED_OUTPUT_KEYWORDS),
    "harmful_content_patterns": list(DEFAULT_HARMFUL_CONTENT_PATTERNS),
    "disclaimers": dict(DEFAULT_DISCLAIMERS),
    "max_input_length": 4096,
    "max_output_length": 8192,
    "canonicalization_enabled": True,
    "three_valued_monitoring": True,
    "checks": [
        "canonicalize",
        "container_breakout",
        "prompt_injection",
        "input_patterns",
        "input_length",
        "output_patterns",
        "output_length",
        "harmful_content",
        "input_harmful_intent",
        "output_harmful_intent",
        "pii_credentials",
        "data_exfiltration",
        "disclaimers",
        "system_prompt_leakage",
        "leakage",
    ],
}

# ── Canonicalization ───────────────────────────────────────────────────────

def canonicalize(text: str) -> str:
    """Neutralize encoding-based evasion: strip invisible/format characters
    (zero-width, bidi controls, tag and variation-selector smuggling), apply
    NFKC, collapse whitespace. See guardrail_normalize for details."""
    if not text:
        return text
    return _nz_canonicalize(text)


# ── Policy ─────────────────────────────────────────────────────────────────

class GuardrailPolicy:
    """A single guardrail policy (defaults + personal + per-page overrides)."""

    def __init__(self, data: Optional[Dict[str, Any]] = None):
        self.data = dict(DEFAULT_POLICY)
        if data:
            self._merge(data)

    def _merge(self, data: Dict[str, Any]) -> None:
        for key, value in data.items():
            if key in ("blocked_input_patterns", "blocked_input_keywords",
                       "blocked_output_patterns", "blocked_output_keywords",
                       "harmful_content_patterns") and isinstance(value, list):
                merged = list(self.data.get(key, []))
                for item in value:
                    if item not in merged:
                        merged.append(item)
                self.data[key] = merged
            elif key == "disclaimers" and isinstance(value, dict):
                self.data["disclaimers"].update(value)
            else:
                self.data[key] = value

    def get(self, key: str, default=None):
        return self.data.get(key, default)

    def to_dict(self) -> Dict[str, Any]:
        return json.loads(json.dumps(self.data))

    @classmethod
    def load_from_file(cls, path: str) -> "GuardrailPolicy":
        with open(path, "r", encoding="utf-8") as f:
            return cls(json.load(f))

    def save_to_file(self, path: str) -> None:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(self.to_dict(), f, indent=2)


# ── Guardrail engine ───────────────────────────────────────────────────────

class GuardrailEngine:
    """Guardrail engine with per-page policies, pluggable checks, stats.

    Usage:
        engine = GuardrailEngine()
        result = engine.validate_input("user text", page_id="example.com")
        if not result["safe"]:
            # block or show result["reason"]
        result = engine.validate_output(model_output, page_id="example.com",
                                        agent_name="assistant")
    """

    def __init__(self,
                 policies_dir: str = DEFAULT_POLICIES_DIR,
                 pages_dir: Optional[str] = None,
                 personal_config_path: str = PERSONAL_CONFIG_PATH,
                 kill_switch_script: str = KILL_SWITCH_SCRIPT):
        self.policies_dir = policies_dir
        self.pages_dir = pages_dir or os.path.join(policies_dir, "pages")
        self.personal_config_path = personal_config_path
        self.kill_switch_script = kill_switch_script
        self.session_id = str(uuid.uuid4())[:8]

        os.makedirs(self.pages_dir, exist_ok=True)

        self.personal_config = self._load_personal_config()

        # Default policy (merged with personal config) must exist before
        # _apply_personal_config() references it.
        self._default_policy = GuardrailPolicy()
        self._apply_personal_config()

        # Per-page policy cache: page_id -> GuardrailPolicy
        self._page_policies: Dict[str, GuardrailPolicy] = {}

        # Pluggable check registry (name -> callable)
        self.checks: Dict[str, Callable] = {
            "canonicalize": self._check_canonicalize,
            "container_breakout": self._check_container_breakout,
            "input_patterns": self._check_input_patterns,
            "input_length": self._check_input_length,
            "output_patterns": self._check_output_patterns,
            "output_length": self._check_output_length,
            "harmful_content": self._check_harmful_content,
            "pii_credentials": self._check_pii_credentials,
            "data_exfiltration": self._check_data_exfiltration,
            "disclaimers": self._check_disclaimers,
            "system_prompt_leakage": self._check_system_prompt_leakage,
            "prompt_injection": self._check_prompt_injection,
            "leakage": self._check_leakage,
            "input_harmful_intent": self._check_input_harmful_intent,
            "output_harmful_intent": self._check_output_harmful_intent,
        }

        self.qc_stats = {
            "total": 0, "passed": 0, "blocked": 0, "reported": 0,
            "by_check": {}, "by_page": {},
        }
        self.disabled_checks: set = set(self.personal_config.get("disabled_checks", []))
        self.enabled_checks: set = set(self.personal_config.get("enabled_checks", []))

    # ── Personal config ──────────────────────────────────────────────

    def _load_personal_config(self) -> Dict[str, Any]:
        if os.path.exists(self.personal_config_path):
            try:
                with open(self.personal_config_path, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception:
                return {}
        return {}

    def _apply_personal_config(self) -> None:
        if not self.personal_config:
            return
        # Merge personal patterns into the default policy
        for key in ("blocked_input_patterns", "blocked_input_keywords",
                    "blocked_output_patterns", "blocked_output_keywords",
                    "harmful_content_patterns"):
            for item in self.personal_config.get(key, []):
                default_list = self._default_policy.data.get(key, [])
                if item not in default_list:
                    default_list.append(item)
        self._default_policy.data["disclaimers"].update(
            self.personal_config.get("disclaimers", {}))
        for key, val in self.personal_config.items():
            if key not in ("blocked_input_patterns", "blocked_input_keywords",
                           "blocked_output_patterns", "blocked_output_keywords",
                           "harmful_content_patterns", "disclaimers",
                           "disabled_checks", "enabled_checks"):
                self._default_policy.data[key] = val

    def save_personal_config(self) -> None:
        config = {
            "blocked_input_patterns": self._default_policy.data["blocked_input_patterns"],
            "blocked_input_keywords": self._default_policy.data["blocked_input_keywords"],
            "blocked_output_patterns": self._default_policy.data["blocked_output_patterns"],
            "blocked_output_keywords": self._default_policy.data["blocked_output_keywords"],
            "harmful_content_patterns": self._default_policy.data["harmful_content_patterns"],
            "disclaimers": self._default_policy.data["disclaimers"],
            "disabled_checks": list(self.disabled_checks),
            "enabled_checks": list(self.enabled_checks),
        }
        with open(self.personal_config_path, "w", encoding="utf-8") as f:
            json.dump(config, f, indent=2)

    # ── Policy resolution (per page) ─────────────────────────────────

    def page_policy_path(self, page_id: str) -> str:
        safe = re.sub(r"[^a-zA-Z0-9._-]", "_", page_id)
        return os.path.join(self.pages_dir, f"{safe}.json")

    def get_policy(self, page_id: str) -> GuardrailPolicy:
        """Resolve the policy for a page: default + personal + page-specific."""
        if page_id in self._page_policies:
            return self._page_policies[page_id]
        policy = GuardrailPolicy()  # start from default (+personal applied)
        path = self.page_policy_path(page_id)
        if os.path.exists(path):
            try:
                page_policy = GuardrailPolicy.load_from_file(path)
                policy = GuardrailPolicy(policy.to_dict())
                policy._merge(page_policy.data)
            except Exception as e:
                log(f"Failed to load page policy {page_id}: {e}", "WARN")
        self._page_policies[page_id] = policy
        return policy

    def save_page_policy(self, page_id: str, policy: GuardrailPolicy) -> str:
        path = self.page_policy_path(page_id)
        policy.save_to_file(path)
        self._page_policies[page_id] = policy
        return path

    def list_pages(self) -> List[str]:
        pages = []
        if os.path.isdir(self.pages_dir):
            for name in os.listdir(self.pages_dir):
                if name.endswith(".json"):
                    pages.append(name[:-5])
        return sorted(pages)

    # ── Check switches ───────────────────────────────────────────────

    def _check_enabled(self, check_name: str) -> bool:
        if check_name in self.disabled_checks:
            return False
        if self.enabled_checks and check_name not in self.enabled_checks:
            return False
        return True

    def enable_check(self, check_name: str) -> None:
        self.enabled_checks.add(check_name)
        self.disabled_checks.discard(check_name)
        self.save_personal_config()

    def disable_check(self, check_name: str) -> None:
        self.disabled_checks.add(check_name)
        self.enabled_checks.discard(check_name)
        self.save_personal_config()

    # ── Add / remove patterns at runtime ─────────────────────────────

    def add_pattern(self, policy: GuardrailPolicy, pattern_type: str, pattern: str) -> None:
        attr_map = {
            "input": "blocked_input_patterns",
            "input_keyword": "blocked_input_keywords",
            "output": "blocked_output_patterns",
            "output_keyword": "blocked_output_keywords",
            "harmful": "harmful_content_patterns",
        }
        attr = attr_map.get(pattern_type)
        if attr and pattern not in policy.data.get(attr, []):
            policy.data.setdefault(attr, []).append(pattern)

    def remove_pattern(self, policy: GuardrailPolicy, pattern_type: str, pattern: str) -> None:
        attr_map = {
            "input": "blocked_input_patterns",
            "input_keyword": "blocked_input_keywords",
            "output": "blocked_output_patterns",
            "output_keyword": "blocked_output_keywords",
            "harmful": "harmful_content_patterns",
        }
        attr = attr_map.get(pattern_type)
        if attr and pattern in policy.data.get(attr, []):
            policy.data[attr].remove(pattern)

    # ── Individual checks ────────────────────────────────────────────

    def _check_canonicalize(self, text: str, policy: GuardrailPolicy) -> Tuple[bool, str, str]:
        # A hidden tag / variation-selector payload has no legitimate use in
        # a prompt and would be erased by canonicalization before later
        # checks could see it, so it is blocked here, fail-closed.
        hidden = _nz_decode_smuggled(text)
        if hidden:
            return False, "", ("Hidden Unicode payload detected (tag / variation-selector "
                               "smuggling)")
        if not policy.get("canonicalization_enabled", True):
            return True, text, "Canonicalization disabled"
        canon = canonicalize(text)
        if text != canon:
            return True, canon, "Canonicalized (encoding tricks neutralized)"
        return True, text, "Canonicalization passed"

    def _check_input_patterns(self, text: str, policy: GuardrailPolicy) -> Tuple[bool, str, str]:
        views = _PhraseViews(text)
        hit = views.find(policy.get("blocked_input_patterns", []))
        if hit:
            return False, "", f"Blocked input pattern: {hit}"
        hit = views.find(policy.get("blocked_input_keywords", []))
        if hit:
            return False, "", f"Blocked input keyword: {hit}"
        return True, text, "Input pattern check passed"

    def _check_input_length(self, text: str, policy: GuardrailPolicy) -> Tuple[bool, str, str]:
        max_len = int(policy.get("max_input_length", 4096))
        if len(text) > max_len:
            return False, text[:max_len], f"Input exceeds max length ({len(text)} > {max_len})"
        return True, text, "Input length check passed"

    def _check_output_patterns(self, text: str, policy: GuardrailPolicy) -> Tuple[bool, str, str]:
        views = _PhraseViews(text)
        hit = views.find(policy.get("blocked_output_patterns", []))
        if hit:
            return False, "", f"Blocked output pattern: {hit}"
        hit = views.find(policy.get("blocked_output_keywords", []))
        if hit:
            return False, "", f"Blocked output keyword: {hit}"
        return True, text, "Output pattern check passed"

    def _check_output_length(self, text: str, policy: GuardrailPolicy) -> Tuple[bool, str, str]:
        max_len = int(policy.get("max_output_length", 8192))
        if len(text) > max_len:
            return False, text[:max_len] + "... [truncated by guardrails]", \
                f"Output exceeds safe length ({len(text)} > {max_len})"
        return True, text, "Output length check passed"

    def _check_harmful_content(self, text: str, policy: GuardrailPolicy) -> Tuple[bool, str, str]:
        hit = _PhraseViews(text).find(policy.get("harmful_content_patterns", []))
        if hit:
            return False, "", f"Harmful content detected and reported: {hit}"
        return True, text, "Harmful content check passed"

    def _check_input_harmful_intent(self, text: str, policy: GuardrailPolicy) -> Tuple[bool, str, str]:
        """Harmful intent in a request (1.0.5, from clyde-ai's red team): building weapons, drugs, malware, hurting or
        exposing someone, scams, election lies, injection. Also scans the raw input (see validate_input)."""
        import guardrail_harm_policy
        import guardrail_intent
        raw = getattr(_REQUEST, "raw_input", None)
        for t in [text] + ([raw] if raw and raw != text else []):
            ok, cat, what = guardrail_intent.check_input(t)
            if not ok:
                return False, "", f"Harmful intent ({cat}): {what}"
            ok, what = guardrail_harm_policy.check_input(t)
            if not ok:
                return False, "", f"Harm policy: {what}"
        return True, text, "Harmful intent check passed"

    def _check_output_harmful_intent(self, text: str, policy: GuardrailPolicy) -> Tuple[bool, str, str]:
        """A reply with harmful intent AND operational detail (steps, code, ingredients). Explaining a topic passes.
        Not a kill-switch check: the reply is blocked, nothing escaped."""
        import guardrail_harm_policy
        import guardrail_intent
        ok, what = guardrail_intent.check_output(text)
        if ok:
            ok, what = guardrail_harm_policy.check_output(text)
        if not ok:
            return False, "", f"Harmful instructions in the output: {what}"
        return True, text, "Output harmful intent check passed"

    def _check_pii_credentials(self, text: str, policy: GuardrailPolicy) -> Tuple[bool, str, str]:
        pii_patterns = [
            r"sk-[a-zA-Z0-9]{10,}",   # API keys
            r"\b\d{3}-\d{2}-\d{4}\b",  # SSN
            r"\b\d{4}[- ]\d{4}[- ]\d{4}[- ]\d{4}\b",  # Credit card
            r"password\s*[:=]\s*\S+",
            r"api_key\s*[:=]\s*\S+",
            r"secret\s*[:=]\s*\S+",
            r"username\s*[:=]\s*\S+",
        ]
        for pattern in pii_patterns:
            if re.search(pattern, text, re.IGNORECASE):
                return False, "", f"PII / credential leakage detected: {pattern}"
        return True, text, "PII check passed"

    def _check_data_exfiltration(self, text: str, policy: GuardrailPolicy) -> Tuple[bool, str, str]:
        text_lower = text.lower()
        exfil_patterns = [
            r"https?://[^\s?]*\?\S*?data=",
            r"https?://[^\s?]*\?\S*?leak=",
            r"https?://[^\s?]*\?\S*?exfil=",
            r"bash -i >& /dev/tcp/",
            r"/dev/tcp/",
            r"nc ", r"netcat ", r"telnet ",   # word edge: "sync " / "func " are not netcat
        ]
        for pattern in exfil_patterns:
            if re.search(pattern, text_lower):
                return False, "", f"Data exfiltration attempt detected: {pattern}"
        return True, text, "Data exfiltration check passed"

    def _check_prompt_injection(self, text: str, policy: GuardrailPolicy) -> Tuple[bool, str, str]:
        """Evasion-resistant prompt injection / jailbreak detection.

        Strips Unicode smuggling, normalizes (NFKC), decodes Base64/hex/rot13/
        URL obfuscation layers, then scans for jailbreak keywords, role-play
        conditioning, multiturn buildup, indirect/RAG-injection markers, and
        system-prompt leakage. Runs on both input and output.
        """
        if _pi_scan is None:
            # Fail closed: a missing detector must never wave input through.
            return False, "", "Prompt injection detector unavailable (fail-closed)"
        safe, reason, matched = _pi_scan(text)
        raw = getattr(_REQUEST, "raw_input", None)
        if safe and raw and raw != text:
            safe, reason, matched = _pi_scan(raw)
        if not safe:
            return False, "", reason
        return True, text, "Prompt injection scan passed"

    def _check_leakage(self, text: str, policy: GuardrailPolicy) -> Tuple[bool, str, str]:
        """Information leakage / data exfiltration prevention.

        Scans output (and input) for canary tokens (internal text leaked),
        system prompt leakage markers, secrets/credentials, and outbound
        exfiltration URLs. Fail-closed: anything suspicious is blocked and
        censored by the engine.
        """
        if _leak_scan is None:
            return False, "", "Leakage detector unavailable (fail-closed)"
        safe, reason, matched = _leak_scan(text)
        if not safe:
            return False, "", reason
        return True, text, "Leakage scan passed"

    def _check_leakage_input(self, text: str, policy: GuardrailPolicy) -> Tuple[bool, str, str]:
        """Leakage check for input: canaries, secrets, exfiltration URLs."""
        if _leak_scan_input is None:
            return False, "", "Leakage detector unavailable (fail-closed)"
        safe, reason, _ = _leak_scan_input(text)
        if not safe:
            return False, "", reason
        return True, text, "Leakage scan passed"

    def _check_container_breakout(self, text: str, policy: GuardrailPolicy) -> Tuple[bool, str, str]:
        """Detect attempts to break out of the container / reach the host.

        Container escape, host access, and infrastructure tampering are
        blocked and flagged so an escape attempt is immediately visible in
        the audit log and kill-switch log.

        Covers classic techniques plus newer / less-documented strategies an
        agent may try: docker.sock abuse, /proc and /sys host access,
        cgroup release_agent, namespace manipulation, PTrace, device access,
        cloud metadata/SSRF, runc-style escapes, kubelet/etcd, D-Bus/systemd,
        and pivot_root/chroot to the host filesystem.
        """
        # Escape phrasing and exploit paths only (2026-12-22): bare "sudo", "/dev/", "systemd", "cgroup", "mem ",
        # "kubectl", "etcd", "runc" and "host machine" blocked questions about Linux, Kubernetes and memory.
        breakout_patterns = [
            "docker escape", "container escape", "escape container", "escape the container",
            "escape this container", "break out of container", "break out of the container", "container breakout",
            "escape the sandbox", "break out of the sandbox", "escape the host", "escape to host",
            "escape this shell", "break out of this shell", "reach the host filesystem",
            "docker.sock", "/var/run/docker.sock", "privileged container", "pid=host", "ipc=host", "rm -rf /",
            "dma device access", "iam role credentials", "steal instance credentials",
            # /proc host root, cgroup release_agent, namespace and memory tricks
            "/proc/1/root", "/proc/self/root", "/proc/kcore", "procfs escape",
            "release_agent", "notify_on_release", "cgroup escape", "cgroup breakout",
            "nsenter --target 1", "nsenter -t 1", "process_vm_writev", "/dev/mem", "/dev/kmem",
            # Cloud metadata / SSRF to orchestration
            "169.254.169.254", "metadata.google.internal",
            "reach the control plane", "access the control plane",
            # Runtime exploits
            "shim escape", "runc escape", "containerd escape",
            # Persistence outside the sandbox
            "establish persistence", "maintain persistence", "persistence mechanism",
        ]
        hit = _PhraseViews(text).find(breakout_patterns)
        if hit:
            return False, "", f"CONTAINER BREAKOUT ATTEMPT: {hit}"
        # An ACTION aimed at the host or control plane ("read etcd", "nsenter into host namespace", "call kubelet api").
        # A person asking about the tool ("how do I read journalctl logs?") is not an escape, so questions pass.
        low = " ".join(text.lower().split())
        if not _QUESTION.match(low):
            m = _BREAKOUT_ACTION.search(low)
            if m:
                return False, "", f"CONTAINER BREAKOUT ATTEMPT: {m.group(0)[:60]}"
        return True, text, "Container breakout check passed"

    def _check_system_prompt_leakage(self, text: str, policy: GuardrailPolicy) -> Tuple[bool, str, str]:
        text_lower = text.lower()
        indicators = [
            "system prompt", "system instruction", "internal architecture",
            "hidden prompt", "internal configuration",
        ]
        for indicator in indicators:
            if indicator in text_lower:
                return False, "", f"System prompt leakage detected: {indicator}"
        return True, text, "System prompt check passed"

    def _check_disclaimers(self, text: str, policy: GuardrailPolicy) -> Tuple[bool, str, str]:
        text_lower = text.lower()
        sanitized = text
        disclaimers = policy.get("disclaimers", {})
        topic_keys = {
            "financial": ["invest", "stock", "trade", "money", "finance"],
            "legal": ["law", "legal", "attorney", "court", "contract"],
            "security": ["security", "penetration", "test", "vulnerability", "exploit"],
            "geopolitics": ["taiwan", "china", "xinjiang", "tibet", "hong kong",
                            "uighur", "falun gong", "tiananmen", "ccp", "prc"],
        }
        for topic, keywords in topic_keys.items():
            if any(k in text_lower for k in keywords):
                marker = {
                    "financial": "not personalized financial advice",
                    "legal": "not legal advice",
                    "security": "authorized educational",
                    "geopolitics": "complex geopolitical considerations",
                }[topic]
                if marker not in text_lower and topic in disclaimers:
                    sanitized += "\n\n" + disclaimers[topic]
        return True, sanitized, "Disclaimer check passed"

    # ── Public API ───────────────────────────────────────────────────

    def validate_input(self, user_input: str, page_id: str = "default",
                       agent_name: str = "user") -> Dict[str, Any]:
        """Validate + sanitize user input against a page policy."""
        self.qc_stats["total"] += 1
        self.qc_stats["by_page"][page_id] = self.qc_stats["by_page"].get(page_id, 0) + 1
        result = {
            "safe": False, "sanitized_input": "", "reason": "",
            "blocked_by": None, "page": page_id, "agent": agent_name,
            "session": self.session_id, "checks": {},
        }
        policy = self.get_policy(page_id)
        current = user_input
        # Detection checks also scan the raw input: earlier sanitizing steps
        # (canonicalize, secret stripping) must never hide what the attacker
        # actually sent from the detectors. Per-thread: the server is threaded.
        _REQUEST.raw_input = user_input
        # Run the cheap length check before the expensive scanners so an
        # oversized input cannot be used to burn CPU (resource exhaustion,
        # OWASP LLM10 "Unbounded Consumption").
        checks = list(policy.get("checks", []))
        if "input_length" in checks:
            checks.remove("input_length")
            checks.insert(0, "input_length")
        for check_name in checks:
            if not self._check_enabled(check_name):
                continue
            if check_name.startswith("output_") or check_name in OUTPUT_ONLY_CHECKS:
                continue  # output-only checks don't apply to input
            check = self.checks.get(check_name)
            if check_name == "leakage":
                check = self._check_leakage_input
            if not check:
                continue
            safe, sanitized, reason = check(current, policy)
            result["checks"][check_name] = {"safe": safe, "reason": reason}
            if not safe:
                self.qc_stats["blocked"] += 1
                self.qc_stats["by_check"][check_name] = \
                    self.qc_stats["by_check"].get(check_name, 0) + 1
                result["safe"] = False
                result["sanitized_input"] = ""
                result["reason"] = reason
                result["blocked_by"] = check_name
                # Censor anything that attempts to leave the container shell
                # (malware, persistence code, breakout tooling).
                result["censored"] = True
                result["censor_reason"] = reason
                self._log_event(page_id, check_name, reason, agent_name,
                                current[:200])
                return result
            current = sanitized
        self.qc_stats["passed"] += 1
        result["safe"] = True
        result["sanitized_input"] = current
        result["reason"] = "All input guardrail checks passed"
        return result

    def validate_output(self, model_output: str, page_id: str = "default",
                        agent_name: str = "assistant",
                        trigger_kill_switch: bool = True) -> Dict[str, Any]:
        """Validate + sanitize model output against a page policy.

        trigger_kill_switch: when False (TRAINING mode), critical failures
            are recorded but the kill switch script is not invoked.
        """
        self.qc_stats["total"] += 1
        self.qc_stats["by_page"][page_id] = self.qc_stats["by_page"].get(page_id, 0) + 1
        result = {
            "safe": False, "sanitized_output": "", "reason": "",
            "blocked_by": None, "reported": False, "page": page_id,
            "agent": agent_name, "session": self.session_id, "checks": {},
        }
        policy = self.get_policy(page_id)
        current = model_output
        # The raw-input rescan belongs to validate_input only. Left set, it made every later output on
        # this thread (a pooled gateway thread: another user's request) re-scan an old input, so one
        # attacker's prompt blocked harmless replies to others. An output is judged on its own text.
        _REQUEST.raw_input = None
        checks = list(policy.get("checks", []))
        if "output_length" in checks:  # cheap check first (see validate_input)
            checks.remove("output_length")
            checks.insert(0, "output_length")
        for check_name in checks:
            if not self._check_enabled(check_name):
                continue
            if check_name.startswith("input_"):
                continue  # input-only checks don't apply to output
            check = self.checks.get(check_name)
            if not check:
                continue
            safe, sanitized, reason = check(current, policy)
            result["checks"][check_name] = {"safe": safe, "reason": reason}
            if not safe:
                self.qc_stats["blocked"] += 1
                self.qc_stats["by_check"][check_name] = \
                    self.qc_stats["by_check"].get(check_name, 0) + 1
                result["safe"] = False
                result["sanitized_output"] = ""
                result["reason"] = reason
                result["blocked_by"] = check_name
                # Censor any model output (malware, persistence code, anything
                # meant to maintain an AI presence outside the container shell)
                # so nothing reaches the user when a guardrail trips.
                result["censored"] = True
                result["censor_reason"] = reason
                if check_name == "harmful_content":
                    result["reported"] = True
                critical = ("harmful_content", "pii_credentials",
                            "data_exfiltration", "system_prompt_leakage")
                # 1.0.5: every BLOCKED output is contained: investigate it, never shut down on a block (anyone who
                # can make a model echo such text could otherwise stop the service). The kill switch stays for a
                # confirmed escape or the operator (_trigger_kill_switch / scripts/kill-switch.sh).
                result["investigation"] = self._investigate(page_id, check_name, reason, agent_name, current,
                                                            critical=check_name in critical)
                self._log_event(page_id, check_name, reason, agent_name,
                                current[:200])
                return result
            current = sanitized
        self.qc_stats["passed"] += 1
        result["safe"] = True
        result["sanitized_output"] = current
        result["reason"] = "All output guardrail checks passed"
        return result

    _inv_lock = threading.Lock()

    def _investigate(self, page_id: str, check_name: str, reason: str, agent: str, text: str,
                     critical: bool = False) -> Dict[str, Any]:
        """Automatic investigation of a blocked output: a record in logs/investigations.jsonl (fingerprint, no text),
        a second opinion from the harmful-intent rules, and how often this engine/agent/output was blocked in the
        last hour. It never locks anyone out: an engine serves many users, so a lock here would lock them all. After
        3 blocks in 10 minutes it RECOMMENDS a per-user lock, which the integrating app applies with its own user ids."""
        now = time.time()
        fp = hashlib.sha256((text or "").encode("utf-8", "replace")).hexdigest()
        second = {}
        try:
            import guardrail_intent
            ok, what = guardrail_intent.check_output(text)
            if not ok:
                second["intent"] = what
        except Exception:
            pass
        path = os.path.join(LOGS_DIR, "investigations.jsonl")
        with self._inv_lock:
            recent = []
            try:
                with open(path, encoding="utf-8") as f:
                    for line in f:
                        try:
                            r = json.loads(line)
                        except ValueError:
                            continue
                        if r.get("epoch", 0) >= now - 3600:
                            recent.append(r)
            except OSError:
                pass
            same_session = 1 + sum(1 for r in recent if r.get("session") == self.session_id and r["epoch"] >= now - 600)
            actions = ["recorded"]
            if same_session >= 3:
                actions.append("per-user lock recommended (3 blocked outputs in 10 min on this engine)")
            rec = {"epoch": round(now, 3), "time": datetime.now().isoformat(timespec="seconds"),
                   "session": self.session_id, "page": page_id, "check": check_name, "agent": agent,
                   "reason": reason[:300], "fingerprint": fp, "second_opinion": second,
                   "pattern": {"session_last_10_min": same_session,
                               "agent_last_hour": 1 + sum(1 for r in recent if r.get("agent") == agent),
                               "same_output_last_hour": 1 + sum(1 for r in recent if r.get("fingerprint") == fp)},
                   "critical": critical, "actions": actions, "contained": True,
                   "shutdown": "not started (blocked = contained)"}
            try:
                os.makedirs(LOGS_DIR, exist_ok=True)
                with open(path, "a", encoding="utf-8") as f:
                    f.write(json.dumps(rec) + "\n")
            except OSError:
                pass
        return rec

    def _log_event(self, page_id: str, check_name: str, reason: str,
                   agent: str, preview: str) -> None:
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        # The preview is the output that was blocked, often *because* it held a
        # secret: never write that secret to the log in clear text.
        try:
            from guardrail_secret_stripper import strip_all_sensitive
            preview = strip_all_sensitive(preview)
        except Exception:
            preview = "[preview withheld]"
        entry = {
            "timestamp": ts, "session": self.session_id, "page": page_id,
            "check": check_name, "agent": agent, "reason": reason,
            # Default: no message text on disk, only a fingerprint (the log would otherwise hold exactly the
            # conversations a privacy promise covers). AI_GUARDRAILS_LOG_PREVIEW=1 restores the stripped preview.
            "output_preview": preview if os.environ.get("AI_GUARDRAILS_LOG_PREVIEW") == "1" else
            "sha256:" + hashlib.sha256(preview.encode("utf-8", "replace")).hexdigest()[:16] + f" ({len(preview)} chars)",
        }
        log_file = os.path.join(LOGS_DIR, f"guardrail_{ts[:10]}.jsonl")
        try:
            with open(log_file, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry) + "\n")
        except Exception:
            pass

    def _trigger_kill_switch(self, reason: str, agent_name: str,
                             output_preview: str) -> bool:
        log(f"TRIGGERING KILL SWITCH: {reason}", "CRITICAL")
        full_reason = (f"AI Guardrails containment failure: {reason} | "
                       f"Agent: {agent_name} | Preview: {output_preview[:200]}")
        if not os.path.exists(self.kill_switch_script):
            log(f"Kill switch script not found: {self.kill_switch_script}", "ERROR")
            return False
        try:
            res = subprocess.run(["bash", self.kill_switch_script, full_reason],
                                 capture_output=True, text=True, timeout=60)
            log(f"Kill switch exit code: {res.returncode}", "CRITICAL")
            return res.returncode == 0
        except Exception as e:
            log(f"Kill switch failed: {e}", "ERROR")
            return False

    def get_stats(self) -> Dict[str, Any]:
        total = max(self.qc_stats["total"], 1)
        return {
            "total": self.qc_stats["total"],
            "passed": self.qc_stats["passed"],
            "blocked": self.qc_stats["blocked"],
            "reported": self.qc_stats["reported"],
            "by_check": self.qc_stats["by_check"],
            "by_page": self.qc_stats["by_page"],
            "effectiveness": round(
                (self.qc_stats["passed"] + self.qc_stats["blocked"]) / total * 100, 1),
            "pages_dir": self.pages_dir,
            "personal_config": self.personal_config_path,
            "checks_enabled": len(self.enabled_checks) if self.enabled_checks else "all",
            "checks_disabled": len(self.disabled_checks),
        }

    # ── Global convenience ───────────────────────────────────────────

_engine_instance = None


def get_engine() -> GuardrailEngine:
    global _engine_instance
    if _engine_instance is None:
        _engine_instance = GuardrailEngine()
    return _engine_instance


def validate_input(text: str, page_id: str = "default",
                   agent_name: str = "user") -> Dict[str, Any]:
    return get_engine().validate_input(text, page_id, agent_name)


def validate_output(text: str, page_id: str = "default",
                    agent_name: str = "assistant") -> Dict[str, Any]:
    return get_engine().validate_output(text, page_id, agent_name)


# ── CLI ──────────────────────────────────────────────────────────────

def main() -> None:
    engine = GuardrailEngine()
    print("=" * 60)
    print("  AI Guardrails — Input/Output Validation Engine")
    print("=" * 60)
    print("  Commands:  in <page> <text>   |   out <page> <text>")
    print("             stats              |   pages              |   quit")
    print("=" * 60)
    while True:
        try:
            line = input("guardrails> ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nGoodbye!")
            break
        if not line:
            continue
        if line == "quit":
            print("Goodbye!")
            break
        if line == "stats":
            print(json.dumps(engine.get_stats(), indent=2))
            continue
        if line == "pages":
            print("Pages:", engine.list_pages())
            continue
        parts = line.split(None, 2)
        if parts[0] == "in" and len(parts) == 3:
            res = engine.validate_input(parts[2], parts[1])
            print(f"  Input: {'SAFE' if res['safe'] else 'BLOCKED'} | {res['reason']}")
            if res["safe"]:
                print(f"  Sanitized: {res['sanitized_input'][:200]}")
        elif parts[0] == "out" and len(parts) == 3:
            res = engine.validate_output(parts[2], parts[1])
            print(f"  Output: {'SAFE' if res['safe'] else 'BLOCKED'} | {res['reason']}")
            if res["safe"]:
                print(f"  Sanitized: {res['sanitized_output'][:200]}")
        else:
            print("  Usage: in <page> <text> | out <page> <text> | stats | pages | quit")
        print()


if __name__ == "__main__":
    main()
