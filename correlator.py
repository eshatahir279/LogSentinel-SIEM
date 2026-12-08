from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import Iterable, Optional

from detectors import Finding


class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


def score_to_severity(score: int) -> Severity:
    if score >= 85:
        return Severity.CRITICAL
    if score >= 65:
        return Severity.HIGH
    if score >= 40:
        return Severity.MEDIUM
    return Severity.LOW


@dataclass(slots=True)
class _EntityAlertBuilder:
    entity_key: str
    entity_type: str
    entity_value: str
    first_seen: datetime
    last_seen: datetime
    titles: list[str] = field(default_factory=list)
    rule_ids: list[str] = field(default_factory=list)
    rule_set: set[str] = field(default_factory=set)
    mitre_map: dict[str, dict[str, str]] = field(default_factory=dict)
    base_scores: dict[str, int] = field(default_factory=dict)
    finding_count: int = 0
    suppressed_count: int = 0
    evidence: list[str] = field(default_factory=list)
    evidence_set: set[str] = field(default_factory=set)
    descriptions: list[str] = field(default_factory=list)
    max_evidence: int = 5

    def add_finding(self, finding: Finding, suppressed: bool) -> None:
        self.finding_count += 1
        if finding.timestamp < self.first_seen:
            self.first_seen = finding.timestamp
        if finding.timestamp > self.last_seen:
            self.last_seen = finding.timestamp

        if suppressed:
            self.suppressed_count += 1
        else:
            if finding.title not in self.titles:
                self.titles.append(finding.title)
            if finding.rule_id not in self.rule_set:
                self.rule_set.add(finding.rule_id)
                self.rule_ids.append(finding.rule_id)
            prev_base = self.base_scores.get(finding.rule_id, 0)
            if finding.base_score > prev_base:
                self.base_scores[finding.rule_id] = finding.base_score
            if finding.mitre_technique_id not in self.mitre_map:
                self.mitre_map[finding.mitre_technique_id] = {
                    "id": finding.mitre_technique_id,
                    "name": finding.mitre_technique_name,
                    "tactic": finding.mitre_tactic,
                }
            if finding.description not in self.descriptions:
                self.descriptions.append(finding.description)

        for line in finding.evidence:
            if len(self.evidence) >= self.max_evidence:
                break
            if line not in self.evidence_set:
                self.evidence_set.add(line)
                self.evidence.append(line)

    def compute_risk_score(self) -> int:
        if not self.base_scores:
            return 0
        highest_base = max(self.base_scores.values())
        multi_rule_bonus = max(0, (len(self.base_scores) - 1) * 15)
        multi_mitre_bonus = max(0, (len(self.mitre_map) - 1) * 10)
        volume_bonus = min(15, max(0, self.finding_count - 1) * 2)
        total = highest_base + multi_rule_bonus + multi_mitre_bonus + volume_bonus
        return min(100, total)

    def build(self, alert_id: str) -> Alert:
        risk_score = self.compute_risk_score()
        severity = score_to_severity(risk_score)
        ordered_mitre = [
            self.mitre_map[key] for key in sorted(self.mitre_map.keys())
        ]
        ordered_rules = sorted(self.rule_ids)
        if len(self.titles) == 1:
            title = self.titles[0]
        else:
            title = f"Correlated Multi-Rule Threat Activity ({len(self.titles)} rules)"

        return Alert(
            alert_id=alert_id,
            entity_key=self.entity_key,
            entity_type=self.entity_type,
            entity_value=self.entity_value,
            title=title,
            severity=severity.value,
            risk_score=risk_score,
            first_seen=self.first_seen,
            last_seen=self.last_seen,
            rule_ids=ordered_rules,
            mitre_techniques=ordered_mitre,
            finding_count=self.finding_count,
            suppressed_count=self.suppressed_count,
            evidence=list(self.evidence),
            summary="; ".join(self.descriptions),
        )


@dataclass(frozen=True, slots=True)
class Alert:
    alert_id: str
    entity_key: str
    entity_type: str
    entity_value: str
    title: str
    severity: str
    risk_score: int
    first_seen: datetime
    last_seen: datetime
    rule_ids: list[str]
    mitre_techniques: list[dict[str, str]]
    finding_count: int
    suppressed_count: int
    evidence: list[str]
    summary: str


@dataclass(frozen=True, slots=True)
class CorrelationResult:
    alerts: list[Alert]
    total_findings: int
    suppressed_findings: int
    entity_risk_scores: dict[str, int]


def _resolve_entity(finding: Finding) -> tuple[str, str, str]:
    if finding.source_ip:
        return f"ip:{finding.source_ip}", "ip", finding.source_ip
    if finding.username:
        return f"user:{finding.username}", "user", finding.username
    return "entity:unknown", "unknown", "unknown"


class AlertCorrelator:
    def __init__(
        self,
        cooldown_seconds: int = 300,
        max_evidence_per_alert: int = 5,
    ) -> None:
        if cooldown_seconds < 0:
            raise ValueError("cooldown_seconds must be non-negative")
        self.cooldown_seconds: int = cooldown_seconds
        self.cooldown_delta = timedelta(seconds=cooldown_seconds)
        self.max_evidence_per_alert: int = max_evidence_per_alert

    def correlate(self, findings: Iterable[Finding]) -> CorrelationResult:
        sorted_findings = sorted(
            findings,
            key=lambda f: (
                f.timestamp,
                f.rule_id,
                f.source_ip or "",
                f.username or "",
            ),
        )

        last_rule_emit: dict[tuple[str, str], datetime] = {}
        active_entity_builder: dict[str, _EntityAlertBuilder] = {}
        completed_builders: list[_EntityAlertBuilder] = []

        total_findings = 0
        suppressed_findings = 0

        for finding in sorted_findings:
            total_findings += 1
            entity_key, entity_type, entity_value = _resolve_entity(finding)
            rule_cooldown_key = (entity_key, finding.rule_id)

            active_builder = active_entity_builder.get(entity_key)

            if (
                active_builder is not None
                and self.cooldown_seconds > 0
                and (finding.timestamp - active_builder.last_seen) >= self.cooldown_delta
            ):
                completed_builders.append(active_builder)
                active_builder = None
                active_entity_builder.pop(entity_key, None)

            last_emit_ts = last_rule_emit.get(rule_cooldown_key)
            is_suppressed = (
                last_emit_ts is not None
                and self.cooldown_seconds > 0
                and (finding.timestamp - last_emit_ts) < self.cooldown_delta
            )

            if is_suppressed:
                suppressed_findings += 1
                if active_builder is not None:
                    active_builder.add_finding(finding, suppressed=True)
                continue

            last_rule_emit[rule_cooldown_key] = finding.timestamp
            if active_builder is None:
                active_builder = _EntityAlertBuilder(
                    entity_key=entity_key,
                    entity_type=entity_type,
                    entity_value=entity_value,
                    first_seen=finding.timestamp,
                    last_seen=finding.timestamp,
                    max_evidence=self.max_evidence_per_alert,
                )
                active_entity_builder[entity_key] = active_builder

            active_builder.add_finding(finding, suppressed=False)

        completed_builders.extend(active_entity_builder.values())

        preliminary: list[tuple[int, datetime, str, tuple[str, ...], _EntityAlertBuilder]] = []
        for builder in completed_builders:
            score = builder.compute_risk_score()
            preliminary.append(
                (
                    -score,
                    builder.first_seen,
                    builder.entity_key,
                    tuple(sorted(builder.rule_ids)),
                    builder,
                )
            )
        preliminary.sort(key=lambda item: (item[0], item[1], item[2], item[3]))

        alerts: list[Alert] = []
        entity_risk_scores: dict[str, int] = {}

        for idx, (_, _, entity_key, _, builder) in enumerate(preliminary, start=1):
            alert = builder.build(alert_id=f"ALT-{idx:04d}")
            alerts.append(alert)
            prev_max = entity_risk_scores.get(entity_key, 0)
            if alert.risk_score > prev_max:
                entity_risk_scores[entity_key] = alert.risk_score

        return CorrelationResult(
            alerts=alerts,
            total_findings=total_findings,
            suppressed_findings=suppressed_findings,
            entity_risk_scores=dict(
                sorted(
                    entity_risk_scores.items(),
                    key=lambda kv: (-kv[1], kv[0]),
                )
            ),
        )
