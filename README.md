# SecureMail Platform

Webmail Flask avec sa chaîne DevSecOps (GitHub Actions) et sa supervision (Grafana).

## Architecture

```
Développeur ─► GitHub ─► GitHub Actions
                          ├─ Tests automatisés ─► Image Docker ─► Trivy (dépendances)
                          ├─ Semgrep (code)
                          ├─ Gitleaks (secrets)
                          └─► Security Gate ─► Déploiement de test ─► OWASP ZAP

SecureMail ─┬─ /metrics ───────────► Prometheus ◄── cAdvisor (CPU, RAM des conteneurs)
            ├─ logs JSON ─► Alloy ─► Loki              ▲
            └─ OpenTelemetry ──────► Tempo             └── Pushgateway ◄── security/scan.py
                                       │
              Prometheus + Loki + Tempo ─► Grafana ─► dashboards
                                                  └─► alertes ─► e-mails dans Mailpit
```

Le déploiement de test est un conteneur temporaire créé dans GitHub Actions, sur un réseau isolé.

## Démarrer

Prérequis : Docker Desktop et Python 3.11 ou plus.

1. La première fois, copier `.env.example` vers `.env` et y mettre une clé (la commande est dans le fichier).
2. Lancer la plateforme :

```powershell
docker compose up -d --build
```

| Service | Adresse |
|---|---|
| SecureMail | http://localhost:5000 |
| Grafana : application | http://localhost:3000/d/securemail-app-monitoring |
| Grafana : logs et traces | http://localhost:3000/d/securemail-logs-traces |
| Grafana : sécurité | http://localhost:3000/d/securemail-security |
| Grafana : alertes | http://localhost:3000/alerting/list |
| E-mails d'alerte (Mailpit) | http://localhost:8026 |
| Prometheus | http://localhost:9090/targets |
| cAdvisor | http://localhost:8080 |

Arrêter : `docker compose down`. Les données restent dans les volumes Docker.
Ne pas ajouter `-v`, qui les supprimerait.

## Démonstrations

**Test de charge** (environ 3 minutes, à suivre dans le dashboard application) :

```powershell
docker compose --profile loadtest run --rm k6
```

**Application arrêtée** : l'alerte arrive dans Mailpit en moins d'une minute.

```powershell
docker stop securemail
docker start securemail
```

**Brute force** : 5 essais refusés, puis blocage et alerte.

```powershell
powershell -ExecutionPolicy Bypass -File security\brute-force-demo.ps1
```

**Scans de sécurité** en local, avec mise à jour du dashboard sécurité :

```powershell
python security\scan.py all
```

En local, ZAP est passif pour économiser la mémoire. L'attaque active est faite par GitHub Actions.
Pour afficher les résultats de GitHub, télécharger les rapports du pipeline, copier les fichiers
`.json` dans `reports\`, puis lancer `python security\scan.py publish`.

**Vulnérabilité bloquée par le pipeline**, sur une branche de démo et jamais sur `main` :

```powershell
python security\vulnerability_demo.py start
python security\vulnerability_demo.py fix
python security\vulnerability_demo.py clean
```

## Politique du Security Gate

| Scanner | Bloque si |
|---|---|
| Gitleaks | un secret est trouvé |
| Semgrep | une faille est HIGH ou CRITICAL |
| Trivy | une faille est HIGH ou CRITICAL et un correctif existe |
| ZAP | une alerte est HIGH |

Un test en échec ou un rapport manquant bloque aussi. Les règles sont dans `security/security_gate.py`.

## Tests

```powershell
pip install -r requirements-dev.txt
python -m pytest -v
```
