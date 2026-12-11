"""Detection engine applying Sigma-subset rules to normalized events."""

from __future__ import annotations

from pathlib import Path

from hosthunt.detect.decoder import decode_powershell_base64
from hosthunt.detect.process_tree import ProcessTree
from hosthunt.detect.sigma import SigmaRule, evaluate_rule, load_rules
from hosthunt.models import Alert, NormalizedEvent


class DetectionEngine:
    """Loads Sigma-subset rules and evaluates them against Sysmon events."""

    def __init__(self, rules: list[SigmaRule] | None = None) -> None:
        self.rules: list[SigmaRule] = rules if rules is not None else []

    @classmethod
    def from_dirs(cls, *dirs: str | Path) -> DetectionEngine:
        rules: list[SigmaRule] = []
        seen_paths: set[str] = set()
        for d in dirs:
            for rule in load_rules(d, include_subdirs=True):
                if rule.source_path not in seen_paths:
                    seen_paths.add(rule.source_path)
                    rules.append(rule)
        return cls(rules=rules)

    def evaluate_event(
        self, event: NormalizedEvent, process_tree: ProcessTree | None = None
    ) -> list[Alert]:
        """Run all loaded rules against a single NormalizedEvent."""
        alerts: list[Alert] = []
        chain = process_tree.get_ancestry_names(event) if process_tree else []
        for rule in self.rules:
            matched, matched_fields = evaluate_rule(rule, event)
            if not matched:
                continue

            decoded: str | None = None
            if event.command_line and (
                "powershell" in (event.image or "").lower()
                or "powershell" in event.command_line.lower()
                or "frombase64string" in event.command_line.lower()
                or "encodedcommand" in event.command_line.lower()
                or " -enc" in event.command_line.lower()
                or " -e " in event.command_line.lower()
            ):
                decoded = decode_powershell_base64(event.command_line)

            alerts.append(
                Alert(
                    rule_id=rule.rule_id,
                    rule_title=rule.title,
                    severity=rule.level,
                    technique_id=rule.technique_id,
                    description=rule.description,
                    false_positives=list(rule.false_positives),
                    event_id=event.id or 0,
                    sysmon_event_id=event.event_id,
                    timestamp=event.timestamp,
                    host=event.host,
                    user=event.user,
                    process_guid=event.process_guid,
                    parent_process_guid=event.parent_process_guid,
                    image=event.image,
                    command_line=event.command_line,
                    decoded_command=decoded,
                    process_chain=list(chain),
                    matched_fields=matched_fields,
                )
            )
        return alerts

    def evaluate_events(self, events: list[NormalizedEvent]) -> list[Alert]:
        """Run all loaded rules against a sequence of events with process tree ancestry."""
        tree = ProcessTree(events)
        alerts: list[Alert] = []
        for ev in events:
            alerts.extend(self.evaluate_event(ev, process_tree=tree))
        return alerts
