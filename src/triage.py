"""Pipeline de triage : chargement des incidents et classification.

En v0.1, la classification utilise un moteur a regles deterministe base sur
des mots-cles et les echecs d'authentification email. L'integration LLM
(Claude Sonnet) est optionnelle via la variable d'environnement
ANTHROPIC_API_KEY.

L'enrichissement automatique (SPF/DKIM/DMARC, IOCs, attachments) et l'audit
log JSONL sont prevus en v0.2. Voir ROADMAP.md.
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path

from .models import Incident, TriageResult


# Mapping type de menace -> equipe responsable
ROUTING = {
    "credential_phishing": "IAM",
    "bec": "Fraud",
    "malware_delivery": "Endpoint",
    "spam": "None",
    "legitimate": "None",
}


def load_incidents(path: str | Path) -> list[Incident]:
    """Charge un batch d'incidents depuis un export JSON."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    return [Incident.model_validate(item) for item in raw]


def _rule_based_triage(incident: Incident) -> TriageResult:
    """Triage par regles : mots-cles + echecs d'authentification."""
    text = (incident.subject + " " + incident.body).lower()
    auth_failed = bool(incident.auth_failures)

    # Heuristique BEC : CEO/CFO + urgence + virement, expediteur externe
    if ("ceo" in text or "ceo" in incident.sender.lower()) and any(
        kw in text for kw in ("wire", "virement", "urgent", "confidential")
    ):
        return TriageResult(
            incident_id=incident.incident_id,
            severity=3,
            threat_type="bec",
            escalate=True,
            routed_to=ROUTING["bec"],
            justification="Demande de virement urgente par usurpation CEO.",
        )

    # Credential phishing : auth fail + reset/credentials/password
    if auth_failed and any(
        kw in text for kw in ("password", "credential", "verify", "reset", "expire")
    ):
        return TriageResult(
            incident_id=incident.incident_id,
            severity=4,
            threat_type="credential_phishing",
            escalate=True,
            routed_to=ROUTING["credential_phishing"],
            justification="Authentification email en echec + appat de reinitialisation de credentials.",
        )

    # Malware delivery : piece jointe + auth fail
    if incident.has_attachments and auth_failed:
        return TriageResult(
            incident_id=incident.incident_id,
            severity=4,
            threat_type="malware_delivery",
            escalate=True,
            routed_to=ROUTING["malware_delivery"],
            justification="Piece jointe avec echec d'authentification expediteur.",
        )

    # Sinon : legitime ou spam
    if not auth_failed:
        return TriageResult(
            incident_id=incident.incident_id,
            severity=1,
            threat_type="legitimate",
            escalate=False,
            routed_to=ROUTING["legitimate"],
            justification="Authentification valide, pas de signal suspect.",
        )

    return TriageResult(
        incident_id=incident.incident_id,
        severity=1,
        threat_type="spam",
        escalate=False,
        routed_to=ROUTING["spam"],
        justification="Pas de signal critique identifie.",
    )


def triage(incident: Incident) -> TriageResult:
    """Triage un incident. Mode regles par defaut."""
    started = datetime.now(timezone.utc).isoformat()
    result = _rule_based_triage(incident)
    # Hook LLM optionnel - desactive par defaut en v0.1
    # if os.environ.get("ANTHROPIC_API_KEY"):
    #     result = _llm_triage(incident)  # a implementer en v0.2
    completed = datetime.now(timezone.utc).isoformat()
    result.triage_started_at = started
    result.triage_completed_at = completed
    return result
