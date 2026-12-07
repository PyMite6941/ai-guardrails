#!/usr/bin/env python3
"""ai-guardrails.policy — load, save, and version JSON policies.

Policies are the declarative source of truth for what the engine blocks.
Each policy file is a JSON document with a `name`, `version`, `description`,
and rule-specific lists. Policies can be reloaded without restarting the
engine, and new versions can be rolled out by writing a new file.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict


class PolicyManager:
    """Manage versioned JSON policy files for a GuardrailEngine."""

    def __init__(self, policy_dir: str | Path):
        self.policy_dir = Path(policy_dir)
        self.policy_dir.mkdir(parents=True, exist_ok=True)
        self.policies: Dict[str, Dict[str, Any]] = {}

    # ------------------------------------------------------------------ load
    def load_all(self) -> Dict[str, Dict[str, Any]]:
        self.policies = {}
        for path in sorted(self.policy_dir.glob("*.json")):
            try:
                with open(path, encoding="utf-8") as f:
                    self.policies[path.stem] = json.load(f)
            except Exception:
                continue
        return dict(self.policies)

    def get(self, name: str) -> Dict[str, Any]:
        return self.policies.get(name, {})

    # ------------------------------------------------------------------- save
    def save(self, name: str, policy: Dict[str, Any]) -> Path:
        """Write (or overwrite) a policy as <name>.json.

        If a file with the same name+version already exists a numeric suffix is
        appended so prior versions are never silently clobbered.
        """
        version = policy.get("version", "1.0.0")
        base = self.policy_dir / f"{name}.json"
        path = base
        counter = 1
        while path.exists():
            # If content identical, no rewrite needed.
            try:
                existing = json.loads(path.read_text(encoding="utf-8"))
                if existing == policy:
                    return path
            except Exception:
                pass
            path = self.policy_dir / f"{name}.v{counter}.json"
            counter += 1
        path.write_text(json.dumps(policy, indent=2) + "\n", encoding="utf-8")
        self.policies[name] = policy
        return path

    def list_versions(self, name: str) -> list[str]:
        return sorted(p.stem for p in self.policy_dir.glob(f"{name}*.json"))
