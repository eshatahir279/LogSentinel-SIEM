from __future__ import annotations

import json
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from correlator import Alert, CorrelationResult, Severity
from parser import ParseStats


def _iso_utc(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _serialize_alert(alert: Alert) -> dict[str, Any]:
    return {
        "alert_id": alert.alert_id,
        "entity_key": alert.entity_key,
        "entity_type": alert.entity_type,
        "entity_value": alert.entity_value,
        "title": alert.title,
        "severity": alert.severity,
        "risk_score": alert.risk_score,
        "first_seen": _iso_utc(alert.first_seen),
        "last_seen": _iso_utc(alert.last_seen),
        "rule_ids": list(alert.rule_ids),
        "mitre_techniques": list(alert.mitre_techniques),
        "finding_count": alert.finding_count,
        "suppressed_count": alert.suppressed_count,
        "summary": alert.summary,
        "evidence": list(alert.evidence),
    }


def build_report_payload(
    result: CorrelationResult,
    parse_stats: ParseStats,
    config_summary: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    severity_counts: dict[str, int] = {
        Severity.CRITICAL.value: 0,
        Severity.HIGH.value: 0,
        Severity.MEDIUM.value: 0,
        Severity.LOW.value: 0,
    }

    ip_stats: dict[str, dict[str, int]] = defaultdict(
        lambda: {"max_risk_score": 0, "alert_count": 0, "finding_count": 0}
    )
    mitre_stats: dict[str, dict[str, Any]] = {}

    for alert in result.alerts:
        if alert.severity in severity_counts:
            severity_counts[alert.severity] += 1

        if alert.entity_type == "ip":
            entry = ip_stats[alert.entity_value]
            entry["alert_count"] += 1
            entry["finding_count"] += alert.finding_count
            if alert.risk_score > entry["max_risk_score"]:
                entry["max_risk_score"] = alert.risk_score

        for tech in alert.mitre_techniques:
            tech_id = tech["id"]
            if tech_id not in mitre_stats:
                mitre_stats[tech_id] = {
                    "id": tech_id,
                    "name": tech["name"],
                    "tactic": tech["tactic"],
                    "alert_count": 0,
                }
            mitre_stats[tech_id]["alert_count"] += 1

    top_offending_ips = [
        {
            "ip": ip,
            "risk_score": stats["max_risk_score"],
            "alert_count": stats["alert_count"],
            "finding_count": stats["finding_count"],
        }
        for ip, stats in sorted(
            ip_stats.items(),
            key=lambda kv: (-kv[1]["max_risk_score"], -kv[1]["finding_count"], kv[0]),
        )
    ]

    mitre_summary = [
        mitre_stats[tech_id]
        for tech_id in sorted(mitre_stats.keys())
    ]

    return {
        "tool": "LogSentinel-SIEM",
        "configuration": config_summary or {},
        "summary": {
            "total_lines": parse_stats.total_lines,
            "parsed_events": parse_stats.parsed_events,
            "malformed_lines": parse_stats.malformed_lines,
            "empty_lines": parse_stats.empty_lines,
            "total_findings": result.total_findings,
            "total_alerts": len(result.alerts),
            "suppressed_findings": result.suppressed_findings,
            "severity_counts": severity_counts,
        },
        "top_offending_ips": top_offending_ips,
        "mitre_attack_summary": mitre_summary,
        "alerts": [_serialize_alert(alert) for alert in result.alerts],
    }


def export_json(
    payload: dict[str, Any],
    output_path: Optional[Path] = None,
) -> str:
    rendered = json.dumps(payload, indent=2) + "\n"
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(rendered, encoding="utf-8")
    return rendered


def export_markdown(
    payload: dict[str, Any],
    output_path: Optional[Path] = None,
) -> str:
    summary = payload["summary"]
    sev = summary["severity_counts"]
    lines: list[str] = [
        "# LogSentinel-SIEM Incident Report",
        "",
        "## Executive Summary",
        "",
        "| Metric | Count |",
        "| --- | ---: |",
        f"| Total Log Lines | {summary['total_lines']} |",
        f"| Parsed Events | {summary['parsed_events']} |",
        f"| Malformed Lines Skipped | {summary['malformed_lines']} |",
        f"| Empty Lines Skipped | {summary['empty_lines']} |",
        f"| Raw Threat Findings | {summary['total_findings']} |",
        f"| Correlated Alerts | {summary['total_alerts']} |",
        f"| Suppressed Duplicates | {summary['suppressed_findings']} |",
        f"| Critical / High / Medium / Low | {sev['CRITICAL']} / {sev['HIGH']} / {sev['MEDIUM']} / {sev['LOW']} |",
        "",
    ]

    top_ips = payload.get("top_offending_ips", [])
    lines.extend(["## Top Offending IPs", ""])
    if top_ips:
        lines.extend(
            [
                "| Source IP | Max Risk Score | Alerts | Findings |",
                "| --- | ---: | ---: | ---: |",
            ]
        )
        for item in top_ips:
            lines.append(
                f"| `{item['ip']}` | {item['risk_score']} | "
                f"{item['alert_count']} | {item['finding_count']} |"
            )
    else:
        lines.append("No offending source IPs detected.")
    lines.append("")

    mitre_rows = payload.get("mitre_attack_summary", [])
    lines.extend(["## MITRE ATT&CK Mappings", ""])
    if mitre_rows:
        lines.extend(
            [
                "| Technique ID | Technique Name | Tactic | Alerts |",
                "| --- | --- | --- | ---: |",
            ]
        )
        for tech in mitre_rows:
            lines.append(
                f"| `{tech['id']}` | {tech['name']} | {tech['tactic']} | {tech['alert_count']} |"
            )
    else:
        lines.append("No MITRE ATT&CK techniques triggered.")
    lines.append("")

    alerts = payload.get("alerts", [])
    lines.extend(["## Security Alerts", ""])
    if not alerts:
        lines.append("No security alerts generated.")
    else:
        for alert in alerts:
            mitre_tags = ", ".join(
                f"{m['id']} ({m['name']})" for m in alert["mitre_techniques"]
            )
            rules_str = ", ".join(f"`{r}`" for r in alert["rule_ids"])
            lines.extend(
                [
                    f"### [{alert['severity']}] {alert['alert_id']} — {alert['title']}",
                    "",
                    f"- **Entity:** `{alert['entity_key']}`",
                    f"- **Risk Score:** {alert['risk_score']} / 100",
                    f"- **Window:** `{alert['first_seen']}` to `{alert['last_seen']}`",
                    f"- **Rules Triggered:** {rules_str}",
                    f"- **MITRE ATT&CK:** {mitre_tags}",
                    f"- **Findings / Suppressed:** {alert['finding_count']} total ({alert['suppressed_count']} suppressed)",
                    f"- **Summary:** {alert['summary']}",
                    "",
                ]
            )
            if alert["evidence"]:
                lines.append("**Sample Evidence:**")
                lines.append("")
                lines.append("```text")
                lines.extend(alert["evidence"])
                lines.append("```")
                lines.append("")

    rendered = "\n".join(lines).rstrip() + "\n"
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(rendered, encoding="utf-8")
    return rendered
