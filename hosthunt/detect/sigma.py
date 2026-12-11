"""Small, well-defined Sigma-subset rule loader and evaluator.

Supported Sigma features:
- Metadata: id, title, level (low/medium/high/critical), description, tags (attack.t*), falsepositives
- Detection field modifiers: exact equality (default), |contains, |startswith, |endswith, |re, |all
- Values: scalars, lists (OR by default; AND with |all), null/empty matching
- Selections: dict of field expressions (AND), or list of dicts (OR)
- Conditions: boolean expressions with `and`, `or`, `not`, parentheses `( )`,
  `1 of <pattern>`, `all of <pattern>`, `1 of them`, `all of them`.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from hosthunt.models import NormalizedEvent

_FIELD_ALIASES: dict[str, str] = {
    "eventid": "event_id",
    "event_id": "event_id",
    "utctime": "timestamp",
    "timestamp": "timestamp",
    "computer": "host",
    "hostname": "host",
    "host": "host",
    "processguid": "process_guid",
    "sourceprocessguid": "process_guid",
    "process_guid": "process_guid",
    "parentprocessguid": "parent_process_guid",
    "parent_process_guid": "parent_process_guid",
    "image": "image",
    "sourceimage": "image",
    "parentimage": "parent_image",
    "parent_image": "parent_image",
    "commandline": "command_line",
    "command_line": "command_line",
    "parentcommandline": "parent_command_line",
    "parent_command_line": "parent_command_line",
    "user": "user",
    "sourceuser": "user",
    "hashes": "hashes",
    "targetimage": "target_image",
    "target_image": "target_image",
    "grantedaccess": "granted_access",
    "granted_access": "granted_access",
    "targetobject": "target_object",
    "targetfilename": "target_object",
    "target_object": "target_object",
    "details": "details",
    "destinationip": "dest_ip",
    "dest_ip": "dest_ip",
    "destinationport": "dest_port",
    "dest_port": "dest_port",
    "destinationhostname": "dest_hostname",
    "dest_hostname": "dest_hostname",
}

_SUPPORTED_MODIFIERS = {"contains", "startswith", "endswith", "re", "all"}


@dataclass
class SigmaRule:
    """Parsed Sigma-subset rule."""

    rule_id: str
    title: str
    level: str
    description: str
    techniques: list[str]
    false_positives: list[str]
    detection: dict[str, Any]
    condition: str
    source_path: str = ""
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def technique_id(self) -> str:
        return ", ".join(self.techniques) if self.techniques else "UNKNOWN"


def _extract_techniques(tags: list[Any] | None) -> list[str]:
    if not tags:
        return []
    techniques: list[str] = []
    for tag in tags:
        s = str(tag).strip()
        lower = s.lower()
        if lower.startswith("attack.t"):
            tid = s.split(".", 1)[1].upper()
            if tid not in techniques:
                techniques.append(tid)
    return techniques


def parse_rule_dict(data: dict[str, Any], source_path: str = "") -> SigmaRule:
    """Validate and construct a SigmaRule from a YAML-loaded dictionary."""
    detection = data.get("detection")
    if not isinstance(detection, dict) or "condition" not in detection:
        raise ValueError(f"Rule {source_path or data.get('title')} missing detection.condition")

    techniques = _extract_techniques(data.get("tags"))
    false_positives = [str(x) for x in (data.get("falsepositives") or [])]

    return SigmaRule(
        rule_id=str(data.get("id") or data.get("title") or Path(source_path).stem),
        title=str(data.get("title") or Path(source_path).stem),
        level=str(data.get("level") or "medium").lower(),
        description=str(data.get("description") or "").strip(),
        techniques=techniques,
        false_positives=false_positives,
        detection={k: v for k, v in detection.items() if k != "condition"},
        condition=str(detection["condition"]).strip(),
        source_path=source_path,
        raw=data,
    )


def load_rules(rules_dir: str | Path, include_subdirs: bool = True) -> list[SigmaRule]:
    """Load all .yml / .yaml Sigma rules from a directory."""
    base = Path(rules_dir)
    if not base.exists():
        return []

    pattern = "**/*.y*ml" if include_subdirs else "*.y*ml"
    rules: list[SigmaRule] = []
    for path in sorted(base.glob(pattern)):
        if path.suffix.lower() not in {".yml", ".yaml"}:
            continue
        with path.open("r", encoding="utf-8") as fh:
            loaded = yaml.safe_load(fh)
        if not isinstance(loaded, dict) or "detection" not in loaded:
            continue
        rules.append(parse_rule_dict(loaded, source_path=str(path)))
    return rules


def _get_event_field(event: NormalizedEvent, field_name: str) -> Any:
    key = field_name.strip().lower()
    if key in ("md5", "sha1", "sha256", "imphash"):
        return event.hashes.get(key.upper())
    attr = _FIELD_ALIASES.get(key)
    if attr:
        val = getattr(event, attr, None)
        if attr == "hashes" and isinstance(val, dict):
            return ",".join(f"{k}={v}" for k, v in val.items())
        return val
    # Fallback to exact raw keys
    if field_name in event.raw:
        return event.raw[field_name]
    return None


def _match_scalar(actual: Any, expected: Any, op: str) -> bool:
    if expected is None:
        return actual is None or str(actual).strip() == ""
    if actual is None:
        return False

    if op == "equals":
        if isinstance(expected, int) and not isinstance(expected, bool):
            try:
                return int(actual) == expected
            except (TypeError, ValueError):
                return False
        return str(actual).lower() == str(expected).lower()

    actual_str = str(actual)
    exp_str = str(expected)

    if op == "contains":
        return exp_str.lower() in actual_str.lower()
    if op == "startswith":
        return actual_str.lower().startswith(exp_str.lower())
    if op == "endswith":
        return actual_str.lower().endswith(exp_str.lower())
    if op == "re":
        return re.search(exp_str, actual_str, re.IGNORECASE) is not None

    raise ValueError(f"Unsupported Sigma modifier: {op}")


def _eval_field_expr(event: NormalizedEvent, field_expr: str, expected: Any) -> tuple[bool, Any]:
    parts = field_expr.split("|")
    field_name = parts[0]
    modifiers = [m.lower() for m in parts[1:] if m]

    for mod in modifiers:
        if mod not in _SUPPORTED_MODIFIERS:
            raise ValueError(f"Unsupported Sigma modifier '|{mod}' in '{field_expr}'")

    require_all = "all" in modifiers
    op_mods = [m for m in modifiers if m != "all"]
    if len(op_mods) > 1:
        raise ValueError(f"Multiple string operators in '{field_expr}' are not supported")
    op = op_mods[0] if op_mods else "equals"

    actual = _get_event_field(event, field_name)
    if isinstance(expected, list):
        if not expected:
            return False, actual
        if require_all:
            matched = all(_match_scalar(actual, item, op) for item in expected)
        else:
            matched = any(_match_scalar(actual, item, op) for item in expected)
        return matched, actual

    return _match_scalar(actual, expected, op), actual


def _eval_selection(
    event: NormalizedEvent, selection_def: Any
) -> tuple[bool, dict[str, Any]]:
    """Evaluate a selection dict (AND) or list of dicts (OR)."""
    if isinstance(selection_def, list):
        for item in selection_def:
            ok, matched_fields = _eval_selection(event, item)
            if ok:
                return True, matched_fields
        return False, {}

    if not isinstance(selection_def, dict):
        raise TypeError(f"Unsupported selection definition type: {type(selection_def).__name__}")

    matched_fields: dict[str, Any] = {}
    for field_expr, expected in selection_def.items():
        ok, actual = _eval_field_expr(event, field_expr, expected)
        if not ok:
            return False, {}
        matched_fields[field_expr] = actual
    return True, matched_fields


# ----------------------------------------------------------------------
# Boolean condition parser
# ----------------------------------------------------------------------
_TOKEN_RE = re.compile(
    r"\(|\)|\b1\s+of\s+(?:them|[A-Za-z0-9_*?-]+)|\ball\s+of\s+(?:them|[A-Za-z0-9_*?-]+)|\band\b|\bor\b|\bnot\b|[A-Za-z0-9_.*?-]+",
    re.IGNORECASE,
)


class _ConditionParser:
    def __init__(self, tokens: list[str], selection_results: dict[str, bool]) -> None:
        self.tokens = tokens
        self.pos = 0
        self.results = selection_results

    def peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def consume(self) -> str:
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def parse(self) -> bool:
        val = self._parse_or()
        if self.pos != len(self.tokens):
            raise ValueError(f"Unexpected token in Sigma condition: {self.tokens[self.pos]}")
        return val

    def _parse_or(self) -> bool:
        left = self._parse_and()
        while (tok := self.peek()) and tok.lower() == "or":
            self.consume()
            right = self._parse_and()
            left = left or right
        return left

    def _parse_and(self) -> bool:
        left = self._parse_not()
        while (tok := self.peek()) and tok.lower() == "and":
            self.consume()
            right = self._parse_not()
            left = left and right
        return left

    def _parse_not(self) -> bool:
        tok = self.peek()
        if tok and tok.lower() == "not":
            self.consume()
            return not self._parse_not()
        return self._parse_atom()

    def _parse_atom(self) -> bool:
        tok = self.peek()
        if tok is None:
            raise ValueError("Unexpected end of Sigma condition")
        if tok == "(":
            self.consume()
            val = self._parse_or()
            if self.consume() != ")":
                raise ValueError("Mismatched parentheses in Sigma condition")
            return val

        self.consume()
        lower = tok.lower()
        if lower.startswith(("1 of ", "all of ")):
            is_all = lower.startswith("all of ")
            pattern = tok.split()[-1]
            if pattern.lower() == "them":
                candidates = [v for k, v in self.results.items() if not k.startswith("filter")]
                if not candidates:
                    candidates = list(self.results.values())
            else:
                candidates = [
                    v for k, v in self.results.items() if fnmatch.fnmatchcase(k.lower(), pattern.lower())
                ]
            if not candidates:
                raise ValueError(f"Condition '{tok}' matched no selection keys")
            return all(candidates) if is_all else any(candidates)

        if tok not in self.results:
            raise ValueError(f"Unknown selection '{tok}' in Sigma condition")
        return self.results[tok]


def evaluate_rule(rule: SigmaRule, event: NormalizedEvent) -> tuple[bool, dict[str, Any]]:
    """Evaluate a SigmaRule against a single NormalizedEvent."""
    sel_results: dict[str, bool] = {}
    matched_by_sel: dict[str, dict[str, Any]] = {}

    for sel_name, sel_def in rule.detection.items():
        ok, fields = _eval_selection(event, sel_def)
        sel_results[sel_name] = ok
        if ok:
            matched_by_sel[sel_name] = fields

    tokens = _TOKEN_RE.findall(rule.condition)
    if not tokens:
        raise ValueError(f"Empty or invalid Sigma condition: '{rule.condition}'")
    matched = _ConditionParser(tokens, sel_results).parse()
    if not matched:
        return False, {}

    combined_fields: dict[str, Any] = {}
    for sel_name, fields in matched_by_sel.items():
        if not sel_name.lower().startswith("filter"):
            combined_fields.update(fields)
    return True, combined_fields
