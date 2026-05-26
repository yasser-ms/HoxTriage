"""Calcul des KPIs et generation du rapport hebdomadaire."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from .models import Incident, TriageResult


@dataclass
class KPIReport:
    n_incidents: int
    mtta_seconds: float
    mttc_seconds: float
    escalation_rate: float
    severity_distribution: dict[int, int]
    threat_type_distribution: dict[str, int]


def _to_dt(iso: str) -> datetime:
    return datetime.fromisoformat(iso.replace("Z", "+00:00"))


def compute_kpis(incidents: list[Incident], results: list[TriageResult]) -> KPIReport:
    """Calcule les KPIs operationnels sur un batch d'incidents traites."""
    n = len(incidents)
    if n == 0:
        return KPIReport(0, 0.0, 0.0, 0.0, {}, {})

    mtta_total = 0.0
    mttc_total = 0.0
    escalated = 0
    sev_counter: Counter = Counter()
    type_counter: Counter = Counter()

    for inc, res in zip(incidents, results):
        reported = _to_dt(inc.reported_at)
        started = _to_dt(res.triage_started_at) if res.triage_started_at else reported
        completed = _to_dt(res.triage_completed_at) if res.triage_completed_at else started
        mtta_total += max(0.0, (started - reported).total_seconds())
        mttc_total += max(0.0, (completed - started).total_seconds())
        if res.escalate:
            escalated += 1
        sev_counter[res.severity] += 1
        type_counter[res.threat_type] += 1

    return KPIReport(
        n_incidents=n,
        mtta_seconds=mtta_total / n,
        mttc_seconds=mttc_total / n,
        escalation_rate=escalated / n,
        severity_distribution=dict(sev_counter),
        threat_type_distribution=dict(type_counter),
    )


def render_report(report: KPIReport) -> str:
    """Genere un rapport markdown lisible pour le management."""
    week = datetime.utcnow().strftime("%Y-W%V")
    lines = [
        f"# Rapport hebdomadaire de triage - {week}",
        "",
        "> Genere automatiquement par HoxTriage v0.1-alpha.",
        "",
        "## Volume",
        f"- Incidents traites : **{report.n_incidents}**",
        f"- Taux d'escalade : **{report.escalation_rate * 100:.1f}%**",
        "",
        "## Performance SLA",
        f"- MTTA (Mean Time To Acknowledge) : **{report.mtta_seconds:.1f} s**",
        f"- MTTC (Mean Time To Classify) : **{report.mttc_seconds:.1f} s**",
        "",
        "## Distribution",
    ]
    if report.severity_distribution:
        lines.append("**Par severite :**")
        for sev in sorted(report.severity_distribution.keys()):
            lines.append(f"- Severite {sev} : {report.severity_distribution[sev]}")
        lines.append("")
    if report.threat_type_distribution:
        lines.append("**Par type :**")
        for t, c in sorted(report.threat_type_distribution.items(), key=lambda x: -x[1]):
            lines.append(f"- {t} : {c}")
    return "\n".join(lines)


def write_report(content: str, output_dir: str | Path = "reports") -> Path:
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    path = out / "weekly_report.md"
    path.write_text(content, encoding="utf-8")
    return path
