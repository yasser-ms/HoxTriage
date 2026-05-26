# HoxTriage

> Outil d'automatisation du triage L1 des incidents phishing : classification de sévérité, escalade structurée, et indicateurs SLA pour le pilotage.

**Statut :** `v0.1-alpha` — squelette fonctionnel, en cours de développement actif. Voir [ROADMAP.md](./ROADMAP.md).

---

## Contexte

Les signalements phishing remontés par les utilisateurs représentent un volume important pour les équipes sécurité de première ligne. La majorité des cas sont **évidents** (spam, mails légitimes, lookalike grossier), mais l'analyste doit les traiter manuellement pour respecter le SLA — au détriment des cas réellement critiques (BEC, malware delivery).

HoxTriage automatise cette première passe :

- **Classification** automatique de la sévérité (1 à 4)
- **Routage** vers l'équipe responsable (IAM, anti-fraude, endpoint, SOC)
- **Génération continue des KPIs** (MTTA, MTTC, taux d'escalade)
- **Reporting hebdomadaire** prêt pour le pilotage management

L'objectif : libérer du temps L1 pour les incidents qui méritent une analyse humaine, et donner aux managers les indicateurs nécessaires au suivi SLA et à l'amélioration continue.

---

## Architecture

```
Incident         Triage           Sortie typée            KPI
signalé   ─────► (règles ──────► (sévérité, type, ─────► (MTTA, MTTC,
                  + LLM)          escalade, équipe)       taux escalade)
                                                              │
                                                              ▼
                                                    Rapport hebdomadaire
                                                       (markdown)
```

---

## Ce qui est implémenté (`v0.1-alpha`)

- ✅ Modèles de données typés (Pydantic) — `Incident`, `TriageResult`
- ✅ Pipeline de triage en mode règles + LLM (Claude Sonnet 4, optionnel)
- ✅ Calcul des indicateurs : MTTA, MTTC, taux d'escalade, distribution de sévérité
- ✅ Génération du rapport hebdomadaire en markdown
- ✅ Dataset de démonstration (3 incidents représentatifs)
- ✅ CLI fonctionnelle

## Ce qui est en cours / prévu (voir [ROADMAP.md](./ROADMAP.md))

- ⏳ Module d'enrichissement automatique : vérification SPF/DKIM/DMARC, scoring de pièces jointes, lookup d'IOCs
- ⏳ Audit log JSONL pour la traçabilité ITIL
- ⏳ Connecteurs ticketing : Jira, ServiceNow
- ⏳ Dashboard web pour le pilotage temps réel
- ⏳ Webhook pour la réception des signalements

---

## Démo rapide

```bash
pip install -r requirements.txt
python -m src.main
```

Le pipeline tourne par défaut en mode déterministe (sans appel API). Pour activer l'intégration Claude :

```bash
cp .env.example .env
# renseigner ANTHROPIC_API_KEY dans .env
python -m src.main
```

---

## Indicateurs produits

| Indicateur | Définition | Usage |
|------------|------------|-------|
| **MTTA** (Mean Time To Acknowledge) | Délai entre le signalement et le début du triage | SLA front, mesure de réactivité |
| **MTTC** (Mean Time To Classify) | Délai de classification | SLA back, mesure de performance du pipeline |
| **Taux d'escalade** | % des incidents routés vers un analyste | Métrique de charge L2 |
| **Distribution de sévérité** | Répartition des incidents par criticité | Identification des tendances |
| **Top types de menaces** | Threat types les plus fréquents | Anticipation des campagnes en cours |

Ces indicateurs sont agrégés automatiquement et restitués dans `reports/weekly_report.md` après chaque exécution.

---

## Auteur

Yasser MOUSSAOUI — [LinkedIn](https://www.linkedin.com/in/yasser-m-9085012b3/) · [GitHub](https://github.com/yasser-ms)

Étudiant en 3e année de Licence Informatique, CY Cergy Paris Université. Stage en cours chez Quovadev (Effitek) sur l'intégration et le support technique.
