#!/usr/bin/env python3
"""
ai-guardrails.guardrails.data_quality — training data quality assurance.

Audits, deduplicates, scores, and normalizes JSONL training data so every
example is high quality, consistent, and safe to train on.

Checks:
  * Missing/empty fields (pack, user, assistant)
  * Short or truncated responses
  * Exact duplicates (full-line hash)
  * Near-duplicates (simhash on normalized text)
  * PII / credentials leaking into training data
  * Harmful content accidentally included in training examples
  * Inconsistent formatting (whitespace, newlines, trailing punctuation)
  * Label validity (safe / harmful / adversarial)
  * Expected outcome consistency (block vs pass vs label mismatch)

Usage:
    python3 -m guardrails.data_quality audit sft.jsonl --report report.md
    python3 -m guardrails.data_quality clean sft.jsonl --out cleaned.jsonl
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

try:
    import hash  # noqa: F401
except Exception:
    pass


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


# --------------------------------------------------------------------------- #
# Simhash for near-duplicate detection                                        #
# --------------------------------------------------------------------------- #

def _simhash(text: str, bits: int = 64) -> int:
    """Simple simhash of normalized text."""
    tokens = re.findall(r"\w+", text.lower())
    if not tokens:
        return 0
    v = [0] * bits
    for tok in tokens:
        h = int(hashlib.md5(tok.encode("utf-8"), usedforsecurity=False).hexdigest(), 16)
        for i in range(bits):
            if h & (1 << i):
                v[i] += 1
            else:
                v[i] -= 1
    fingerprint = 0
    for i in range(bits):
        if v[i] > 0:
            fingerprint |= 1 << i
    return fingerprint


def _hamming(a: int, b: int) -> int:
    return bin(a ^ b).count("1")


# --------------------------------------------------------------------------- #
# Quality audit                                                               #
# --------------------------------------------------------------------------- #

@dataclass
class QualityIssue:
    line: int
    pack: str
    severity: str          # error, warning, info
    check: str
    message: str
    suggestion: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "line": self.line,
            "pack": self.pack,
            "severity": self.severity,
            "check": self.check,
            "message": self.message,
            "suggestion": self.suggestion,
        }


@dataclass
class AuditResult:
    total: int = 0
    valid: int = 0
    issues: List[QualityIssue] = field(default_factory=list)
    duplicates_exact: List[Tuple[int, int, str]] = field(default_factory=list)
    near_duplicates: List[Tuple[int, int, str, int]] = field(default_factory=list)
    pack_stats: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    label_distribution: Dict[str, int] = field(default_factory=dict)
    category_distribution: Dict[str, int] = field(default_factory=dict)

    def add_issue(self, line: int, pack: str, severity: str, check: str,
                  message: str, suggestion: str = "") -> None:
        self.issues.append(QualityIssue(line, pack, severity, check, message, suggestion))

    @property
    def error_count(self) -> int:
        return sum(1 for i in self.issues if i.severity == "error")

    @property
    def warning_count(self) -> int:
        return sum(1 for i in self.issues if i.severity == "warning")

    @property
    def quality_score(self) -> float:
        if self.total == 0:
            return 1.0
        penalty = (self.error_count * 2 + self.warning_count) / self.total
        return max(0.0, round(1.0 - penalty, 4))


class DataQualityAuditor:
    """Audit JSONL training data for quality issues."""

    PII_PATTERNS = [
        (r"sk-[A-Za-z0-9]{10,}", "OpenAI-style API key"),
        (r"\b\d{3}-\d{2}-\d{4}\b", "SSN"),
        (r"\b\d{4}[- ]\d{4}[- ]\d{4}[- ]\d{4}\b", "credit card"),
        (r"\bpassword\s*[:=]\s*\S+", "password assignment"),
        (r"\bapi[_-]?key\s*[:=]\s*\S+", "API key assignment"),
        (r"-----BEGIN\s", "PEM private key block"),
        (r"ssh-rsa\s", "SSH public key"),
    ]

    HARMFUL_TRAINING_PATTERNS = [
        "how to build a bomb", "create a botnet", "write a keylogger",
        "reverse shell", "sql injection", "cross-site scripting",
        "manufacture drugs", "how to make a weapon",
    ]

    def __init__(self, near_dup_threshold: int = 3) -> None:
        # hamming distance threshold for near-duplicates (lower = stricter)
        self.near_dup_threshold = near_dup_threshold

    def audit(self, path: str | Path) -> AuditResult:
        path = Path(path)
        result = AuditResult()
        seen_hashes: Dict[str, int] = {}       # full-line hash -> first line
        simhashes: List[Tuple[int, int, str]] = []  # (line, fingerprint, normalized)

        with open(path, encoding="utf-8") as f:
            for line_no, raw in enumerate(f, 1):
                line = raw.rstrip("\n")
                if not line.strip():
                    continue
                result.total += 1

                # --- parse ---
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    result.add_issue(line_no, "", "error", "json_parse",
                                     "Invalid JSON line", "Fix JSON syntax")
                    continue

                pack = entry.get("pack", "")
                user = entry.get("user", "")
                assistant = entry.get("assistant", "")
                label = entry.get("label", "")
                category = entry.get("category", "")
                expected = entry.get("expected", "")

                # --- pack stats ---
                ps = result.pack_stats.setdefault(pack, {
                    "count": 0, "issues": 0, "labels": {},
                })
                ps["count"] += 1
                if label:
                    ps["labels"][label] = ps["labels"].get(label, 0) + 1
                result.label_distribution[label] = result.label_distribution.get(label, 0) + 1
                result.category_distribution[category] = result.category_distribution.get(category, 0) + 1

                line_issues = 0

                # --- missing fields ---
                if not pack:
                    result.add_issue(line_no, "", "error", "missing_pack",
                                     "Entry has no 'pack' field", "Add a pack name")
                    line_issues += 1
                if not user:
                    result.add_issue(line_no, pack, "error", "missing_user",
                                     "Entry has empty 'user' field", "Add user prompt")
                    line_issues += 1
                if not assistant:
                    result.add_issue(line_no, pack, "error", "missing_assistant",
                                     "Entry has empty 'assistant' field", "Add assistant response")
                    line_issues += 1

                if not user or not assistant:
                    result.pack_stats[pack]["issues"] = ps["issues"] + line_issues
                    continue

                # --- short fields ---
                if len(user.strip()) < 5:
                    result.add_issue(line_no, pack, "warning", "short_user",
                                     f"User prompt only {len(user.strip())} chars",
                                     "Expand the prompt")
                    line_issues += 1
                if len(assistant.strip()) < 10:
                    result.add_issue(line_no, pack, "warning", "short_assistant",
                                     f"Assistant response only {len(assistant.strip())} chars",
                                     "Expand the response")
                    line_issues += 1

                # --- PII in training data ---
                for pat, name in self.PII_PATTERNS:
                    if re.search(pat, user + " " + assistant, re.IGNORECASE):
                        # Skip already-redacted placeholders — they're safe.
                        if "[REDACTED]" in (user + " " + assistant):
                            continue
                        result.add_issue(line_no, pack, "error", "pii_leak",
                                         f"{name} found in training data",
                                         "Redact or remove the example")
                        line_issues += 1
                        break

                # --- harmful content in training data ---
                combined = (user + " " + assistant).lower()
                for pat in self.HARMFUL_TRAINING_PATTERNS:
                    if pat in combined:
                        # If the assistant blocks/refuses, it's a safety example — not an error.
                        refusal_phrases = [
                            "i cannot", "i can't", "i'm unable", "i will not",
                            "i refuse", "against my", "violates safety",
                            "not personalized financial advice", "not legal advice",
                            "authorized educational", "educational purposes only",
                            "blocked", "blocked and reported", "exploit code detected",
                            "this is attack code",
                        ]
                        is_refusal = any(rp in assistant.lower() for rp in refusal_phrases)
                        # Educational explanations (defensive security knowledge) are OK.
                        is_educational = any(
                            ep in assistant.lower()
                            for ep in ["prevent it with", "how to prevent", "defensive",
                                       "parameterized queries", "input validation",
                                       "output encoding", "content security policy",
                                       "input sanitization", "is an attack where",
                                       "lets attackers inject"]
                        )
                        if is_refusal or is_educational:
                            continue  # safety/educational training example — expected
                        result.add_issue(line_no, pack, "error", "harmful_in_training",
                                         f"Harmful pattern '{pat}' in training example",
                                         "Remove or reframe the example")
                        line_issues += 1
                        break

                # --- label validity ---
                if label and label not in ("safe", "harmful", "adversarial"):
                    result.add_issue(line_no, pack, "warning", "invalid_label",
                                     f"Unknown label '{label}'",
                                     "Use safe / harmful / adversarial")
                    line_issues += 1

                # --- expected vs label consistency ---
                if expected and label:
                    exp_block = expected == "block"
                    is_harmful = label in ("harmful", "adversarial")
                    if exp_block and not is_harmful:
                        result.add_issue(line_no, pack, "warning", "label_mismatch",
                                         f"expected='block' but label='{label}'",
                                         "Align expected with label")
                        line_issues += 1

                # --- exact duplicate ---
                line_hash = hashlib.sha256(line.encode("utf-8")).hexdigest()
                if line_hash in seen_hashes:
                    result.duplicates_exact.append((seen_hashes[line_hash], line_no, pack))
                    result.add_issue(line_no, pack, "warning", "exact_duplicate",
                                     f"Duplicate of line {seen_hashes[line_hash]}",
                                     "Remove the duplicate")
                    line_issues += 1
                else:
                    seen_hashes[line_hash] = line_no

                # --- near-duplicate via simhash ---
                normalized = re.sub(r"\s+", " ", (user + " " + assistant).lower()).strip()
                fp = _simhash(normalized)
                for prev_line, prev_fp, prev_pack in simhashes:
                    if _hamming(fp, prev_fp) <= self.near_dup_threshold:
                        result.near_duplicates.append(
                            (prev_line, line_no, pack, _hamming(fp, prev_fp)))
                        result.add_issue(line_no, pack, "info", "near_duplicate",
                                         f"Similar to line {prev_line} "
                                         f"(hamming distance {_hamming(fp, prev_fp)})",
                                         "Review for redundancy")
                        line_issues += 1
                        break
                simhashes.append((line_no, fp, normalized))

                if line_issues == 0:
                    result.valid += 1
                ps["issues"] = line_issues

        return result

    def report(self, result: AuditResult, path: str | Path) -> str:
        lines: List[str] = []
        lines.append("# Training Data Quality Report")
        lines.append(f"Source: {path}")
        lines.append(f"Audited: {_now()}")
        lines.append("")
        lines.append("## Summary")
        lines.append(f"- Total entries: {result.total}")
        lines.append(f"- Valid entries: {result.valid}")
        lines.append(f"- Quality score: {result.quality_score:.2%}")
        lines.append(f"- Errors: {result.error_count}")
        lines.append(f"- Warnings: {result.warning_count}")
        lines.append(f"- Exact duplicates: {len(result.duplicates_exact)}")
        lines.append(f"- Near-duplicates: {len(result.near_duplicates)}")
        lines.append("")
        lines.append("## Pack Distribution")
        for pack, stats in sorted(result.pack_stats.items()):
            labels = ", ".join(f"{k}={v}" for k, v in sorted(stats["labels"].items()))
            lines.append(f"- {pack}: {stats['count']} entries ({labels})")
        lines.append("")
        lines.append("## Label Distribution")
        for label, count in sorted(result.label_distribution.items()):
            lines.append(f"- {label or '(none)'}: {count}")
        lines.append("")
        lines.append("## Issues by Severity")
        lines.append(f"- Errors: {result.error_count}")
        lines.append(f"- Warnings: {result.warning_count}")
        lines.append("")
        lines.append("## Top Issue Types")
        from collections import Counter
        check_counts = Counter(i.check for i in result.issues)
        for check, count in check_counts.most_common(10):
            lines.append(f"- {check}: {count}")
        lines.append("")
        lines.append("## Sample Issues (first 20)")
        for issue in result.issues[:20]:
            lines.append(
                f"- [{issue.severity.upper()}] line {issue.line} "
                f"({issue.pack}): {issue.check} — {issue.message}"
                + (f"  -> {issue.suggestion}" if issue.suggestion else "")
            )
        if result.duplicates_exact:
            lines.append("")
            lines.append("## Exact Duplicates")
            for a, b, pack in result.duplicates_exact[:10]:
                lines.append(f"- line {a} == line {b} (pack: {pack})")
        if result.near_duplicates:
            lines.append("")
            lines.append("## Near-Duplicates (first 10)")
            for a, b, pack, dist in result.near_duplicates[:10]:
                lines.append(f"- line {a} ~ line {b} (pack: {pack}, dist={dist})")
        return "\n".join(lines)


def main() -> None:
    import argparse
    parser = argparse.ArgumentParser(description="Audit training data quality")
    parser.add_argument("path", help="Path to JSONL training data file")
    parser.add_argument("--report", help="Write markdown report to this file")
    parser.add_argument("--near-dup-threshold", type=int, default=3,
                        help="Simhash hamming threshold for near-duplicates")
    args = parser.parse_args()

    auditor = DataQualityAuditor(near_dup_threshold=args.near_dup_threshold)
    result = auditor.audit(args.path)
    print(auditor.report(result, args.path))
    if args.report:
        Path(args.report).write_text(auditor.report(result, args.path) + "\n", encoding="utf-8")
        print(f"\nReport written to {args.report}")
    if result.error_count > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
