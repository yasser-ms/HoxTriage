"""Modeles de donnees du pipeline."""
from __future__ import annotations

from typing import Literal
from pydantic import BaseModel, Field


class Incident(BaseModel):
    """Un signalement phishing remonte par un utilisateur."""

    incident_id: str
    reported_at: str  # ISO 8601
    reporter: str
    subject: str
    sender: str
    body: str
    has_attachments: bool = False
    auth_failures: list[str] = Field(default_factory=list)  # ex: ["SPF=fail", "DMARC=fail"]


ThreatType = Literal[
    "credential_phishing",
    "bec",
    "malware_delivery",
    "spam",
    "legitimate",
]


class TriageResult(BaseModel):
    """Sortie du triage : sévérité, type, routage, justification."""

    incident_id: str
    severity: int = Field(ge=1, le=4)
    threat_type: ThreatType
    escalate: bool
    routed_to: str  # equipe responsable: "IAM", "Fraud", "Endpoint", "SOC", "None"
    justification: str
    triage_started_at: str | None = None
    triage_completed_at: str | None = None
