"""Template registry for mapping detection rules and languages to deterministic patch templates."""

from __future__ import annotations

from pathlib import Path
from typing import Optional
import yaml

from analyst.common.types import CandidateFinding
from analyst.patching.base import PatchResult, PatchTemplate


def normalize_language(lang_or_file: str) -> str:
    """Normalize language name or file path to standard 'python', 'javascript', or 'typescript'."""
    lower = lang_or_file.lower().strip()
    if lower.endswith(".py") or lower in ("py", "python"):
        return "python"
    if lower.endswith(".ts") or lower.endswith(".tsx") or lower in ("ts", "typescript"):
        return "typescript"
    if lower.endswith(".js") or lower.endswith(".jsx") or lower.endswith(".mjs") or lower in ("js", "javascript"):
        return "javascript"
    return lower


class TemplateRegistry:
    """Registry holding all deterministic patch templates and no-template rationales."""

    def __init__(self, no_template_path: Optional[Path] = None):
        self._templates: list[PatchTemplate] = []
        self._by_rule_and_lang: dict[tuple[str, str], list[PatchTemplate]] = {}
        self._no_template_path = no_template_path or Path(__file__).parent / "no_template.yaml"
        self._no_templates: dict[str, dict] = {}
        self._load_no_templates()

    def _load_no_templates(self) -> None:
        if self._no_template_path.exists():
            data = yaml.safe_load(self._no_template_path.read_text(encoding="utf-8")) or {}
            for item in data.get("no_template_rules", []):
                self._no_templates[item["rule_id"]] = item

    def register(self, template: PatchTemplate) -> None:
        """Register a patch template for its declared rule IDs and languages."""
        self._templates.append(template)
        for rule_id in template.rule_ids:
            for lang in template.languages:
                norm_lang = normalize_language(lang)
                key = (rule_id, norm_lang)
                if key not in self._by_rule_and_lang:
                    self._by_rule_and_lang[key] = []
                self._by_rule_and_lang[key].append(template)

    def get_templates(self, rule_id: str, language: str) -> list[PatchTemplate]:
        """Retrieve all templates registered for this rule_id and language."""
        norm_lang = normalize_language(language)
        return self._by_rule_and_lang.get((rule_id, norm_lang), [])

    def find_applicable_template(
        self, finding: CandidateFinding, source: bytes
    ) -> Optional[tuple[PatchTemplate, PatchResult]]:
        """Find the first template that can apply to the finding, returning the template and PatchResult."""
        norm_lang = normalize_language(finding.file)
        candidates = self.get_templates(finding.rule_id, norm_lang)
        for template in candidates:
            try:
                if template.can_apply(finding, source):
                    res = template.apply(finding, source)
                    if res is not None:
                        return template, res
            except Exception:
                continue
        return None

    def get_no_template_info(self, rule_id: str) -> Optional[dict]:
        """Return rationale info if rule_id is explicitly recorded as having no template."""
        return self._no_templates.get(rule_id)

    def all_registered_rule_ids(self) -> set[str]:
        """Set of all rule IDs that have at least one registered template."""
        return {r for (r, _) in self._by_rule_and_lang.keys()}

    def all_no_template_rule_ids(self) -> set[str]:
        """Set of all rule IDs recorded in no_template.yaml."""
        return set(self._no_templates.keys())


_GLOBAL_REGISTRY: Optional[TemplateRegistry] = None


def get_registry() -> TemplateRegistry:
    """Return the initialized global template registry singleton."""
    global _GLOBAL_REGISTRY
    if _GLOBAL_REGISTRY is None:
        _GLOBAL_REGISTRY = TemplateRegistry()
        _register_all_templates(_GLOBAL_REGISTRY)
    return _GLOBAL_REGISTRY


def _register_all_templates(registry: TemplateRegistry) -> None:
    """Import and register all template classes."""
    from analyst.patching.sqli import SQLIPythonTemplate, SQLIJSTSTemplate
    from analyst.patching.xss import (
        XSSHTMLPythonTemplate,
        XSSSafeFilterTemplate,
        XSSRTSPythonTemplate,
        XSSDOMPurifyJSTemplate,
        XSSEscapeJSTemplate,
    )
    from analyst.patching.cmdinj import CMDINJPythonTemplate, CMDINJJSTemplate
    from analyst.patching.pathtrav import PathTravPythonTemplate, PathTravJSTSTemplate
    from analyst.patching.deser import DeserPythonTemplate, DeserJSTSTemplate
    from analyst.patching.ssrf import SSRFPythonTemplate, SSRFJSTSTemplate
    from analyst.patching.redir import RedirPythonTemplate, RedirJSTemplate
    from analyst.patching.secrets import SecretsPythonTemplate, SecretsJSTSTemplate
    from analyst.patching.auth import AuthPythonTemplate, AuthJSTSTemplate
    from analyst.patching.crypto import CryptoPythonTemplate, CryptoJSTSTemplate
    from analyst.patching.tls import TLSPythonTemplate, TLSJSTSTemplate
    from analyst.patching.config import ConfigPythonTemplate, ConfigJSTSTemplate
    from analyst.patching.jwt import JWTPythonTemplate, JWTJSTSTemplate
    from analyst.patching.cors import CORSPythonTemplate, CORSJSTSTemplate
    from analyst.patching.xxe import XXEPythonTemplate, XXEJSTSTemplate
    from analyst.patching.ssti import SSTIPythonTemplate, SSTIJSTSTemplate
    from analyst.patching.zipslip import ZipSlipPythonTemplate, ZipSlipJSTSTemplate

    # SQLI
    registry.register(SQLIPythonTemplate())
    registry.register(SQLIJSTSTemplate())

    # XSS
    registry.register(XSSHTMLPythonTemplate())
    registry.register(XSSSafeFilterTemplate())
    registry.register(XSSRTSPythonTemplate())
    registry.register(XSSDOMPurifyJSTemplate())
    registry.register(XSSEscapeJSTemplate())

    # CMDINJ
    registry.register(CMDINJPythonTemplate())
    registry.register(CMDINJJSTemplate())

    # PATHTRAV
    registry.register(PathTravPythonTemplate())
    registry.register(PathTravJSTSTemplate())

    # DESER
    registry.register(DeserPythonTemplate())
    registry.register(DeserJSTSTemplate())

    # SSRF
    registry.register(SSRFPythonTemplate())
    registry.register(SSRFJSTSTemplate())

    # REDIR
    registry.register(RedirPythonTemplate())
    registry.register(RedirJSTemplate())

    # SECRETS
    registry.register(SecretsPythonTemplate())
    registry.register(SecretsJSTSTemplate())

    # AUTH
    registry.register(AuthPythonTemplate())
    registry.register(AuthJSTSTemplate())

    # CRYPTO
    registry.register(CryptoPythonTemplate())
    registry.register(CryptoJSTSTemplate())

    # TLS
    registry.register(TLSPythonTemplate())
    registry.register(TLSJSTSTemplate())

    # CONFIG
    registry.register(ConfigPythonTemplate())
    registry.register(ConfigJSTSTemplate())

    # JWT
    registry.register(JWTPythonTemplate())
    registry.register(JWTJSTSTemplate())

    # CORS
    registry.register(CORSPythonTemplate())
    registry.register(CORSJSTSTemplate())

    # XXE
    registry.register(XXEPythonTemplate())
    registry.register(XXEJSTSTemplate())

    # SSTI
    registry.register(SSTIPythonTemplate())
    registry.register(SSTIJSTSTemplate())

    # ZIPSLIP
    registry.register(ZipSlipPythonTemplate())
    registry.register(ZipSlipJSTSTemplate())

