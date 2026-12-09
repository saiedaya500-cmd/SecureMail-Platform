"""Lance les scanners de sécurité avec Docker, en local comme dans GitHub Actions.

Usage :
  python security/scan.py semgrep     analyse du code (SAST)
  python security/scan.py gitleaks    recherche de secrets
  python security/scan.py trivy       dépendances et image Docker (SCA)
  python security/scan.py zap         attaque de l'application déployée (DAST)
  python security/scan.py all         les quatre (ZAP en mode passif, plus léger),
                                      puis le Security Gate et le dashboard
  python security/scan.py publish     envoie les rapports déjà présents au dashboard

Les rapports sont écrits dans reports/. L'image analysée est securemail:scan,
ou celle de la variable IMAGE.
"""
import http.cookiejar
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import security_gate

ROOT = Path(__file__).resolve().parent.parent
REPORTS = ROOT / "reports"
IMAGE = os.environ.get("IMAGE", "securemail:scan")
PUSHGATEWAY = "http://localhost:9091/metrics/job/security"

# Versions fixées par empreinte : un tag peut être déplacé, pas une empreinte.
SEMGREP = "semgrep/semgrep:1.188.0@sha256:6b9720fe4840fd9469f9189ce61a8cfa5ff6200c786e7ef5a822c3ec58f880c8"
GITLEAKS = "ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f"
TRIVY = "ghcr.io/aquasecurity/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36"
ZAP = "ghcr.io/zaproxy/zaproxy@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c"

# Déploiement de test attaqué par ZAP : un conteneur jetable sur un réseau isolé.
TARGET = "securemail-dast"
TARGET_PORT = 5998


def docker(*args, check=True, **kwargs):
    return subprocess.run(["docker", *args], check=check, **kwargs)


def image_exists():
    return docker("image", "inspect", IMAGE, check=False, capture_output=True).returncode == 0


def build_image():
    docker("build", "-q", "-t", IMAGE, str(ROOT))


def semgrep():
    docker(
        "run", "--rm", "-v", f"{ROOT}:/src", "-w", "/src", SEMGREP,
        "semgrep", "scan", "--metrics=off",
        "--config", "p/python", "--config", "p/flask", "--config", "p/security-audit",
        "--config", "p/dockerfile", "--config", "p/docker-compose", "--config", "p/github-actions",
        "--text", "--json-output=reports/semgrep.json",
        "app", "security", "Dockerfile", "docker-compose.yml", ".github",
    )


def gitleaks():
    # Le dépôt appartient à un autre utilisateur que celui du conteneur : Git doit l'accepter.
    docker(
        "run", "--rm", "--user", "0", "-v", f"{ROOT}:/repo", "-w", "/repo",
        "-e", "GIT_CONFIG_COUNT=1", "-e", "GIT_CONFIG_KEY_0=safe.directory", "-e", "GIT_CONFIG_VALUE_0=/repo",
        GITLEAKS, "git", ".", "--redact", "--verbose", "--no-banner", "--exit-code", "0",
        "--report-format", "json", "--report-path", "reports/gitleaks.json",
    )


def trivy():
    if not image_exists():
        build_image()
    docker(
        "run", "--rm", "-v", "/var/run/docker.sock:/var/run/docker.sock",
        "-v", "trivy-cache:/root/.cache", "-v", f"{REPORTS}:/reports", TRIVY,
        "image", "--quiet", "--scanners", "vuln",
        "--format", "json", "--output", "/reports/trivy.json", IMAGE,
    )


def demo_session():
    """Attend l'application, se connecte et renvoie le cookie de session."""
    cookies = http.cookiejar.CookieJar()
    browser = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cookies))
    url = f"http://127.0.0.1:{TARGET_PORT}/login"

    for _ in range(30):
        try:
            page = browser.open(url, timeout=5).read().decode()
            break
        except (urllib.error.URLError, ConnectionError):
            time.sleep(1)
    else:
        raise SystemExit("Le déploiement de test ne répond pas.")

    token = re.search(r'name="csrf_token" value="([^"]+)"', page)[1]
    form = {"username": "aya", "password": "SecureMail123!", "csrf_token": token}
    response = browser.open(url, urllib.parse.urlencode(form).encode(), timeout=10)
    if not response.url.endswith("/inbox"):
        raise SystemExit("Connexion au déploiement de test impossible.")
    return ";".join(f"{cookie.name}={cookie.value}" for cookie in cookies)


def zap(active=True):
    """Actif : ZAP envoie de vraies attaques. Passif : il visite et observe seulement."""
    if not image_exists():
        build_image()
    # ZAP n'est pas root dans son conteneur : il doit pouvoir écrire ses rapports.
    output = REPORTS / "zap"
    output.mkdir(exist_ok=True)
    output.chmod(0o777)
    for name in ("zap.json", "zap.html"):
        (output / name).unlink(missing_ok=True)

    docker("network", "create", TARGET)
    try:
        docker("run", "-d", "--rm", "--name", TARGET, "--network", TARGET,
               "-p", f"127.0.0.1:{TARGET_PORT}:5000", IMAGE)

        # ZAP ajoute ce cookie à chaque requête, pour tester aussi les pages protégées.
        rule = {
            "description": "session", "enabled": "true", "matchtype": "REQ_HEADER",
            "matchstr": "Cookie", "regex": "false", "replacement": demo_session(),
        }
        settings = {f"replacer.full_list(0).{key}": value for key, value in rule.items()}
        script = "zap-baseline.py"
        if active:
            script = "zap-full-scan.py"
            settings["scanner.maxScanDurationInMins"] = 12
            settings["scanner.maxRuleDurationInMins"] = 1
        config = " ".join(f"-config {key}={value}" for key, value in settings.items())

        # -I : les alertes ne font pas échouer ZAP, c'est le Security Gate qui décide.
        docker("run", "--rm", "--network", TARGET, "-v", f"{output}:/zap/wrk", ZAP,
               script, "-t", f"http://{TARGET}:5000/inbox", "-m", "1", "-T", "15",
               "-J", "zap.json", "-r", "zap.html", "-I", "-z", config)
    finally:
        docker("stop", TARGET, check=False)
        docker("network", "rm", TARGET, check=False)

    for name in ("zap.json", "zap.html"):
        (REPORTS / name).write_bytes((output / name).read_bytes())


def publish():
    """Envoie les résultats à Prometheus pour le dashboard de sécurité."""
    tools = list(security_gate.SCANNERS)
    findings, problems = security_gate.evaluate(REPORTS, {}, tools)
    metrics = security_gate.to_metrics(findings, problems, tools).encode()
    request = urllib.request.Request(PUSHGATEWAY, data=metrics, method="PUT")
    try:
        # Adresse constante et locale : aucun utilisateur ne peut la modifier.
        urllib.request.urlopen(request, timeout=10)  # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
        print("Dashboard de sécurité mis à jour : http://localhost:3000/d/securemail-security")
    except urllib.error.URLError as error:
        print(f"Dashboard non mis à jour, la plateforme est-elle démarrée ? ({error})")


def run_all():
    # L'un après l'autre, pour limiter la mémoire utilisée.
    # Les anciens rapports sont vidés : un scan raté ne peut pas passer pour un succès.
    for filename, _ in security_gate.SCANNERS.values():
        (REPORTS / filename).write_text("", encoding="utf-8")
    build_image()
    for scanner in (semgrep, gitleaks, trivy, zap):
        print(f"\n=== {scanner.__name__} ===", flush=True)
        try:
            # En local, ZAP reste passif : l'attaque complète demande trop de mémoire.
            scanner(active=False) if scanner is zap else scanner()
        except subprocess.CalledProcessError as error:
            print(f"{scanner.__name__} a échoué (code {error.returncode})")
    publish()
    return security_gate.main(REPORTS)


COMMANDS = {
    "semgrep": semgrep, "gitleaks": gitleaks, "trivy": trivy, "zap": zap,
    "all": run_all, "publish": publish,
}

if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in COMMANDS:
        sys.exit(__doc__)
    REPORTS.mkdir(exist_ok=True)
    sys.exit(COMMANDS[sys.argv[1]]())
