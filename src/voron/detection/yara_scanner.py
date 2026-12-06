"""YARA scanning with a strict no-matched-bytes contract.

The scanner exposes rule names, tags, metadata, string identifiers and byte
offsets. Matched bytes are discarded. This is what keeps findings metadata-only
even when a rule matches a credential-shaped string.
"""
from __future__ import annotations

import logging
from pathlib import Path

import yara

from ..errors import RuleCompilationError
from ..models import Severity, YaraHit

log = logging.getLogger(__name__)

SEVERITIES = {severity.value: severity for severity in Severity}
MAX_OFFSETS_PER_STRING = 16
RULE_SUFFIXES = {".yar", ".yara"}


class YaraScanner:
    """Compile a rules directory once and reuse it for every scan."""

    def __init__(self, rules_dir: Path, timeout_seconds: int = 15) -> None:
        self.rules_dir = Path(rules_dir)
        self.timeout_seconds = timeout_seconds
        self._rules = self._compile()

    def _compile(self) -> yara.Rules:
        if not self.rules_dir.is_dir():
            raise RuleCompilationError(f"rules directory not found: {self.rules_dir}")
        rule_files = sorted(
            path
            for path in self.rules_dir.rglob("*")
            if path.is_file() and path.suffix.lower() in RULE_SUFFIXES
        )
        if not rule_files:
            raise RuleCompilationError(f"no YARA rules found in {self.rules_dir}")
        filepaths = {str(path): str(path) for path in rule_files}
        try:
            rules = yara.compile(filepaths=filepaths)
        except yara.Error as exc:  # pragma: no cover - depends on rule authoring
            raise RuleCompilationError(f"YARA compilation failed: {exc}") from exc
        log.info("yara_rules_compiled", extra={"rules": len(rule_files)})
        return rules

    @property
    def rule_sources(self) -> list[str]:
        return sorted(
            str(path.relative_to(self.rules_dir))
            for path in self.rules_dir.rglob("*")
            if path.is_file() and path.suffix.lower() in RULE_SUFFIXES
        )

    def scan(self, data: bytes) -> list[YaraHit]:
        """Scan bytes and return metadata-only hits."""
        if not data:
            return []
        try:
            matches = self._rules.match(data=data, timeout=self.timeout_seconds)
        except yara.TimeoutError as exc:
            log.warning("yara_timeout")
            raise RuleCompilationError("YARA scan timed out") from exc
        except yara.Error as exc:
            raise RuleCompilationError(f"YARA scan failed: {exc}") from exc

        hits: list[YaraHit] = []
        for match in matches:
            string_ids: list[str] = []
            offsets: list[int] = []
            for string_match in match.strings:
                identifier = getattr(string_match, "identifier", "?")
                if identifier not in string_ids:
                    string_ids.append(identifier)
                # yara-python >= 4.3 exposes .instances; older builds expose
                # .offset/.matched_data directly.
                instances = getattr(string_match, "instances", None)
                if instances is not None:
                    for instance in instances[:MAX_OFFSETS_PER_STRING]:
                        offsets.append(int(instance.offset))
                elif hasattr(string_match, "offset"):
                    offsets.append(int(string_match.offset))
            meta = _json_safe_meta(match.meta)
            severity = SEVERITIES.get(str(meta.get("severity", "")).lower(), Severity.MEDIUM)
            hits.append(
                YaraHit(
                    rule=match.rule,
                    tags=list(match.tags),
                    severity=severity,
                    string_ids=string_ids,
                    offsets=sorted(set(offsets))[:MAX_OFFSETS_PER_STRING],
                    meta=meta,
                )
            )
        return sorted(hits, key=lambda hit: hit.rule)


def _json_safe_meta(meta: dict[object, object]) -> dict[str, object]:
    safe: dict[str, object] = {}
    for key, value in meta.items():
        if isinstance(value, (str, int, float, bool)) or value is None:
            safe[str(key)] = value
        else:
            safe[str(key)] = str(value)
    return safe
