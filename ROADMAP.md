# ROADMAP

> Plan de construction de HoxTriage. Les indicateurs de statut reflètent l'état réel du repo.

## v0.1-alpha — Squelette du pipeline (ACTUEL)

Statut : **livré** (mai 2026)

- [x] Modèles de données typés (incident, résultat de triage)
- [x] Pipeline de triage : règles + intégration LLM optionnelle
- [x] Calcul des KPIs principaux (MTTA, MTTC, taux d'escalade)
- [x] Génération du rapport hebdomadaire en markdown
- [x] Dataset de démonstration (3 incidents)
- [x] CLI fonctionnelle

## v0.2 — Enrichissement et traçabilité (PROCHAINE ÉTAPE)

Cible : juin 2026.

Cette étape ajoute la pré-qualification automatique des incidents et la traçabilité ITIL nécessaire à toute exploitation en environnement régulé.

- [ ] Module d'enrichissement : vérification SPF/DKIM/DMARC, détection de domaines lookalike par regex, scoring des pièces jointes (extensions dangereuses, double-extension)
- [ ] Audit log JSONL : trace par incident avec horodatage, signaux extraits, classification, décision d'escalade
- [ ] Tests unitaires sur les modules de triage et de calcul KPI
- [ ] Documentation du format d'entrée (schéma JSON des signalements)

## v0.3 — Intégrations

Cible : juillet 2026.

- [ ] Dashboard web (Flask) : visualisation en temps réel des KPIs, file d'attente de triage, statistiques par équipe
- [ ] Connecteurs ticketing : push automatique vers Jira ou ServiceNow selon le type de menace
- [ ] Webhook entrant : réception en flux des signalements depuis l'outil de sensibilisation utilisateur
- [ ] Export CSV des KPIs pour reporting bureautique

## v0.4 — Préparation à l'exploitation

Cible : août 2026.

- [ ] Gestion sécurisée des credentials (variables d'environnement, vault)
- [ ] Tests d'intégration end-to-end
- [ ] Documentation déploiement (installation, configuration, exploitation)
- [ ] Monitoring et alerting sur la santé du pipeline

## Hors-périmètre

- Intégration directe à une API spécifique (Hoxhunt, M365 Phish-Report) — le projet consomme un format d'export JSON standardisé, l'intégration ferait l'objet d'un module dédié
- Sandboxing dynamique des pièces jointes — fait par des outils spécialisés en amont du pipeline
- Authentification utilisateur / RBAC — c'est un outil interne aux équipes sécurité, géré au niveau de l'infrastructure d'hébergement
