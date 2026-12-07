"""ai-guardrails package — pluggable input/output guardrails for LLMs."""

from .core import GuardrailEngine, GuardrailResult, RuleFn

__all__ = ["GuardrailEngine", "GuardrailResult", "RuleFn"]
__version__ = "0.1.0"
