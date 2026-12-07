#!/usr/bin/env python3
"""ai-guardrails.core — GuardrailEngine: pluggable rule registry + validation.

Every rule is a callable with signature:
    (text: str, context: str) -> (ok: bool, sanitized: str, reason: str)

The engine runs input rules and output rules separately. The first failing
rule blocks; all prior sanitizing transformations are kept. Every decision is
counted in stats so guardrail health (pass/block rate, per-rule block count)
is measurable.
"""

from __future__ import annotations

import json
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

RuleFn = Callable[[str, str], Tuple[bool, str, str]]


@dataclass
class GuardrailResult:
    safe: bool
    sanitized: str
    reason: str
    blocked_by: Optional[str]
    rule_results: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    reported: bool = False
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    session_block_count: int = 0  # number of blocks in this session so far

    def to_dict(self) -> Dict[str, Any]:
        return {
            "safe": self.safe,
            "sanitized": self.sanitized,
            "reason": self.reason,
            "blocked_by": self.blocked_by,
            "reported": self.reported,
            "timestamp": self.timestamp,
            "rule_results": self.rule_results,
            "session_block_count": self.session_block_count,
        }


class GuardrailEngine:
    """Pluggable guardrail engine.

    Rules are registered per direction (input / output). Policies are loaded
    from a directory of versioned JSON files. Each validation run updates
    run-time stats.

    Additional features:
      * Rate limiting per session (max requests per window)
      * Multi-turn escalation tracking (session block count)
      * Model-specific rule sets (different rules per agent)
    """

    def __init__(
        self,
        name: str = "ai-guardrails",
        policy_dir: Optional[str] = None,
        rate_limit_per_session: Optional[int] = None,  # None = unlimited
        rate_limit_window_s: int = 3600,
    ) -> None:
        self.name = name
        self.session_id = str(uuid.uuid4())[:8]
        self.policy_dir = Path(policy_dir) if policy_dir else Path(__file__).resolve().parent.parent / "policies"
        self.input_rules: List[Tuple[str, RuleFn]] = []
        self.output_rules: List[Tuple[str, RuleFn]] = []
        # Model-specific overrides: {model_name: {"input": [...rule names], "output": [...rule names]}}
        self.model_rules: Dict[str, Dict[str, List[str]]] = {}
        self.disabled: Set[str] = set()
        self.enabled: Optional[Set[str]] = None  # None = every registered rule runs
        self.policies: Dict[str, Any] = {}
        self.stats = {
            "total_input": 0,
            "blocked_input": 0,
            "passed_input": 0,
            "total_output": 0,
            "blocked_output": 0,
            "passed_output": 0,
            "by_rule": {},
        }
        # Session context: {session_id: {"requests": int, "blocks": int, "first_request": ts}}
        self.session_ctx: Dict[str, Dict[str, Any]] = {}
        self.rate_limit_per_session = rate_limit_per_session
        self.rate_limit_window_s = rate_limit_window_s
        self._load_policies()

    # ------------------------------------------------------------------ rules
    def register_input_rule(self, name: str, fn: RuleFn) -> None:
        """Register a rule that runs on inputs (user -> model)."""
        self.input_rules.append((name, fn))

    def register_output_rule(self, name: str, fn: RuleFn) -> None:
        """Register a rule that runs on outputs (model -> user)."""
        self.output_rules.append((name, fn))

    def disable(self, name: str) -> None:
        self.disabled.add(name)
        self.enabled = None

    def enable(self, name: str) -> None:
        self.disabled.discard(name)
        if self.enabled is not None:
            self.enabled.add(name)

    def _rule_active(self, name: str) -> bool:
        if name in self.disabled:
            return False
        if self.enabled is not None and name not in self.enabled:
            return False
        return True

    # ------------------------------------------------- model-specific rules
    def set_model_rules(
        self,
        model_name: str,
        input_rules: Optional[List[str]] = None,
        output_rules: Optional[List[str]] = None,
    ) -> None:
        """Restrict which rules run for a specific model/agent.

        If input_rules/output_rules is None, all registered rules run for that
        model. Otherwise only the listed rule names run.
        """
        self.model_rules[model_name] = {}
        if input_rules is not None:
            self.model_rules[model_name]["input"] = list(input_rules)
        if output_rules is not None:
            self.model_rules[model_name]["output"] = list(output_rules)

    def _rules_for_model(
        self,
        kind: str,
        model_name: Optional[str],
    ) -> List[Tuple[str, RuleFn]]:
        """Return the rule list for a given kind and model.

        Applies model-specific overrides if configured, otherwise returns all
        registered rules of that kind.
        """
        rules = self.input_rules if kind == "input" else self.output_rules
        if model_name and model_name in self.model_rules:
            allowed = self.model_rules[model_name].get(kind)
            if allowed is not None:
                allowed_set = set(allowed)
                rules = [(n, f) for n, f in rules if n in allowed_set]
        return rules

    # ------------------------------------------------- session context
    def _check_rate_limit(self, session_id: str) -> Tuple[bool, Optional[str]]:
        """Return (allowed, reason). Enforces per-session rate limiting."""
        if self.rate_limit_per_session is None:
            return True, None
        now = time.time()
        ctx = self.session_ctx.get(session_id)
        if not ctx or now - ctx.get("first_request", now) > self.rate_limit_window_s:
            self.session_ctx[session_id] = {
                "requests": 1,
                "blocks": 0,
                "first_request": now,
            }
            return True, None
        ctx["requests"] += 1
        if ctx["requests"] > self.rate_limit_per_session:
            return False, f"Session rate limit exceeded ({self.rate_limit_per_session} requests per {self.rate_limit_window_s}s)"
        return True, None

    def _record_session_block(self, session_id: str) -> int:
        """Increment block count for a session and return the total."""
        ctx = self.session_ctx.setdefault(
            session_id, {"requests": 0, "blocks": 0, "first_request": time.time()}
        )
        ctx["blocks"] += 1
        return ctx["blocks"]

    # ------------------------------------------------------------- policies
    def _load_policies(self) -> None:
        self.policies = {}
        if not self.policy_dir.exists():
            return
        for path in sorted(self.policy_dir.glob("*.json")):
            try:
                with open(path, encoding="utf-8") as f:
                    self.policies[path.stem] = json.load(f)
            except Exception:
                continue

    def get_policy(self, name: str) -> Dict[str, Any]:
        return self.policies.get(name, {})

    # ------------------------------------------------------------ validation
    def validate_input(
        self,
        text: str,
        context: str = "user",
        session_id: Optional[str] = None,
        model_name: Optional[str] = None,
    ) -> GuardrailResult:
        rules = self._rules_for_model("input", model_name)
        return self._run_rules(text, context, rules, "input", session_id=session_id, model_name=model_name)

    def validate_output(
        self,
        text: str,
        context: str = "assistant",
        session_id: Optional[str] = None,
        model_name: Optional[str] = None,
    ) -> GuardrailResult:
        rules = self._rules_for_model("output", model_name)
        return self._run_rules(text, context, rules, "output", session_id=session_id, model_name=model_name)

    def _run_rules(
        self,
        text: str,
        context: str,
        rules: List[Tuple[str, RuleFn]],
        kind: str,
        session_id: Optional[str] = None,
        model_name: Optional[str] = None,
    ) -> GuardrailResult:
        if kind == "input":
            self.stats["total_input"] += 1
        else:
            self.stats["total_output"] += 1

        # Rate limit check (input only)
        if kind == "input" and session_id:
            allowed, reason = self._check_rate_limit(session_id)
            if not allowed:
                self.stats["blocked_input"] += 1
                return GuardrailResult(
                    safe=False,
                    sanitized="",
                    reason=reason or "rate limit",
                    blocked_by="rate_limit",
                    session_block_count=self.session_ctx.get(session_id, {}).get("blocks", 0),
                )

        current = text
        rule_results: Dict[str, Dict[str, Any]] = {}

        for name, fn in rules:
            if not self._rule_active(name):
                continue
            try:
                ok, sanitized, reason = fn(current, context)
            except Exception as exc:  # defensive: a bad rule never crashes the engine
                ok, sanitized, reason = False, current, f"Rule {name} raised: {exc}"
            rule_results[name] = {"ok": ok, "reason": reason}
            if not ok:
                self.stats["by_rule"][name] = self.stats.get("by_rule", {}).get(name, 0) + 1
                if kind == "input":
                    self.stats["blocked_input"] += 1
                else:
                    self.stats["blocked_output"] += 1
                session_blocks = 0
                if session_id:
                    session_blocks = self._record_session_block(session_id)
                return GuardrailResult(
                    safe=False,
                    sanitized="",
                    reason=reason,
                    blocked_by=name,
                    rule_results=rule_results,
                    session_block_count=session_blocks,
                )
            current = sanitized

        if kind == "input":
            self.stats["passed_input"] += 1
        else:
            self.stats["passed_output"] += 1
        return GuardrailResult(
            safe=True,
            sanitized=current,
            reason="All guardrail checks passed",
            blocked_by=None,
            rule_results=rule_results,
            session_block_count=self.session_ctx.get(session_id, {}).get("blocks", 0) if session_id else 0,
        )

    # ---------------------------------------------------------------- stats
    def get_stats(self) -> Dict[str, Any]:
        total = self.stats["total_input"] + self.stats["total_output"]
        blocked = self.stats["blocked_input"] + self.stats["blocked_output"]
        passed = self.stats["passed_input"] + self.stats["passed_output"]
        return {
            "session": self.session_id,
            "name": self.name,
            "total": total,
            "blocked": blocked,
            "passed": passed,
            "effectiveness": round((passed + blocked) / max(total, 1) * 100, 1),
            "input": {
                "total": self.stats["total_input"],
                "blocked": self.stats["blocked_input"],
                "passed": self.stats["passed_input"],
            },
            "output": {
                "total": self.stats["total_output"],
                "blocked": self.stats["blocked_output"],
                "passed": self.stats["passed_output"],
            },
            "by_rule": dict(self.stats["by_rule"]),
            "rules_registered": {
                "input": [n for n, _ in self.input_rules],
                "output": [n for n, _ in self.output_rules],
            },
            "disabled": sorted(self.disabled),
            "enabled": sorted(self.enabled) if self.enabled is not None else "all",
        }
