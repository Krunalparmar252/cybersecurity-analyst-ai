"""Deterministic Patch Generation Framework.

Provides AST- and span-anchored patch templates for all supported vulnerability
classes across Python, JavaScript, and TypeScript, backed by a 5-stage validation gate.
"""

from analyst.patching.base import PatchResult, PatchTemplate
from analyst.patching.registry import TemplateRegistry, get_registry

__all__ = [
    "PatchResult",
    "PatchTemplate",
    "TemplateRegistry",
    "get_registry",
]

