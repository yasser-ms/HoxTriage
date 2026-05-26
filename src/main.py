"""CLI HoxTriage : lance le pipeline de triage sur un batch d'incidents."""
from __future__ import annotations

import argparse
import sys

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

from . import __version__
from .kri import compute_kpis, render_report, write_report
from .triage import load_incidents, triage


def main() -> int:
    ap = argparse.ArgumentParser(description="HoxTriage - triage des incidents phishing")
    ap.add_argument("--input", default="data/sample_incidents.json")
    args = ap.parse_args()

    print(f"=== HoxTriage v{__version__} ===")
    incidents = load_incidents(args.input)
    print(f"Charges : {len(incidents)} incident(s)\n")

    results = []
    for inc in incidents:
        res = triage(inc)
        results.append(res)
        esc = "OUI" if res.escalate else "non"
        print(
            f"[{inc.incident_id}] sev={res.severity} "
            f"| {res.threat_type:<20s} "
            f"| route={res.routed_to:<10s} "
            f"| escalade={esc}"
        )

    print("\n=== Indicateurs ===")
    kpi = compute_kpis(incidents, results)
    print(f"MTTA : {kpi.mtta_seconds:.1f}s | MTTC : {kpi.mttc_seconds:.1f}s")
    print(f"Taux d'escalade : {kpi.escalation_rate * 100:.1f}%")
    print(f"Distribution severite : {kpi.severity_distribution}")

    out = write_report(render_report(kpi))
    print(f"\nRapport ecrit : {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
