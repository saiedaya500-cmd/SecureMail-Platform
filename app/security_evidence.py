"""Preuves de sécurité affichées dans la page Monitoring.

Toutes les données viennent de sources existantes ; rien n'est inventé :
  - Loki        : événements login_failed / login_blocked / csrf_rejected / idor_blocked ;
  - Mailpit     : e-mails d'alerte « Brute force détecté » envoyés par Grafana ;
  - Prometheus  : compteurs securemail_login_attempts_total ;
  - reports/    : rapports Semgrep, Gitleaks, Trivy, ZAP et pytest (JSON) ;
  - GitHub API  : runs, jobs et artifacts du pipeline (demo-sqli-* et main).

Si une source manque, la carte l'indique (« Preuve disponible dans GitHub Actions »).
"""
import io
import json
import os
import threading
import time
import urllib.parse
import urllib.request
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

try:
    import security_gate
except ImportError:  # image construite sans le Security Gate
    security_gate = None


LOKI_URL = os.environ.get("LOKI_URL", "")
MAILPIT_URL = os.environ.get("MAILPIT_URL", "")
REPORTS_DIR = Path(os.environ.get("REPORTS_DIR", "/reports"))
GITHUB_REPO = os.environ.get("GITHUB_REPO", "")
# Optionnel, lecture seule : permet de lire le contenu des artifacts (rapports des scanners).
GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "")
GITHUB_ACTIONS_URL = (
    f"https://github.com/{GITHUB_REPO}/actions" if GITHUB_REPO else "https://github.com"
)

SECURITY_EVENTS = ("login_failed", "login_blocked", "csrf_rejected", "idor_blocked")
LOKI_WINDOW_HOURS = 72  # durée de rétention de Loki (monitoring/loki/loki.yml)

_cache = {}
_cache_lock = threading.Lock()


def cached(seconds):
    """Garde le résultat quelques secondes : la page reste rapide et GitHub n'est pas saturé."""
    def decorator(function):
        def wrapper():
            now = time.monotonic()
            with _cache_lock:
                hit = _cache.get(function.__name__)
                if hit and now - hit[0] < seconds:
                    return hit[1]
            value = function()
            with _cache_lock:
                _cache[function.__name__] = (now, value)
            return value
        wrapper.__name__ = function.__name__
        return wrapper
    return decorator


def clear_cache():
    with _cache_lock:
        _cache.clear()


def http_json(url, timeout=2.5):
    """GET JSON ; renvoie None si le service est indisponible."""
    if not url.startswith(("http://", "https://")):
        return None
    request = urllib.request.Request(
        url, headers={"Accept": "application/json", "User-Agent": "securemail-monitoring"}
    )
    try:
        # URL construite à partir de variables d'environnement, jamais de l'utilisateur.
        with urllib.request.urlopen(request, timeout=timeout) as response:  # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
            return json.load(response)
    except (OSError, ValueError):
        return None


def utc_text(timestamp):
    return datetime.fromtimestamp(timestamp, timezone.utc).strftime("%d/%m/%Y %H:%M:%S UTC")


# --- Loki ----------------------------------------------------------------

@cached(20)
def loki_events():
    """Derniers événements de sécurité écrits par l'application (None si Loki absent)."""
    if not LOKI_URL:
        return None
    end = time.time_ns()
    start = end - LOKI_WINDOW_HOURS * 3600 * 10**9
    query = (
        '{service_name="securemail"} |= "event" | json | event=~"'
        + "|".join(SECURITY_EVENTS) + '"'
    )
    url = LOKI_URL.rstrip("/") + "/loki/api/v1/query_range?" + urllib.parse.urlencode({
        "query": query, "start": start, "end": end, "limit": 500, "direction": "backward",
    })
    data = http_json(url)
    if data is None or data.get("status") != "success":
        return None

    events = []
    for stream in data["data"]["result"]:
        for timestamp, line in stream["values"]:
            try:
                record = json.loads(line)
            except ValueError:
                continue
            events.append({
                "timestamp": int(timestamp) / 1e9,
                "time": utc_text(int(timestamp) / 1e9),
                "event": record.get("event"),
                "ip": record.get("ip", "—"),
                "username": record.get("username", "—"),
                "path": record.get("path", "/login"),
                "trace_id": record.get("trace_id", ""),
            })
    events.sort(key=lambda event: event["timestamp"], reverse=True)
    return events


# --- Mailpit -------------------------------------------------------------

@cached(30)
def mailpit_alerts():
    """E-mails d'alerte Grafana reçus dans Mailpit (None si Mailpit absent)."""
    if not MAILPIT_URL:
        return None
    data = http_json(MAILPIT_URL.rstrip("/") + "/api/v1/messages?limit=200")
    if data is None:
        return None
    return [
        {"subject": message["Subject"], "time": github_time(message["Created"][:19] + "Z")}
        for message in data.get("messages", [])
    ]


# --- Rapports locaux ------------------------------------------------------

def read_report(name):
    path = REPORTS_DIR / name
    try:
        return json.loads(path.read_text(encoding="utf-8")), utc_text(path.stat().st_mtime)
    except (OSError, ValueError):
        return None, None


@cached(30)
def scanner_reports():
    """Résultats des scanners, lus avec les mêmes fonctions que le Security Gate."""
    results = {}
    if security_gate is None:
        return results
    for tool, (filename, read) in security_gate.SCANNERS.items():
        report, date = read_report(filename)
        if report is None:
            results[tool] = None
            continue
        try:
            findings = read(report)
        except (ValueError, LookupError, TypeError, AttributeError):
            results[tool] = None
            continue
        findings.sort(key=lambda f: security_gate.SEVERITIES.index(f["severity"]))
        results[tool] = {
            "date": date,
            "file": f"reports/{filename}",
            "findings": findings,
            "severities": Counter(f["severity"] for f in findings),
            "blocking": [f for f in findings if f["blocking"]],
        }

    available = [tool for tool, result in results.items() if result is not None]
    if available:
        findings, problems = security_gate.evaluate(REPORTS_DIR, {}, available)
        results["gate"] = {
            "accepted": security_gate.is_accepted(findings, problems),
            "tools": available,
            "missing": [tool for tool in security_gate.SCANNERS if tool not in available],
            "problems": problems,
        }
    return results


@cached(30)
def test_results():
    """Résultats pytest (reports/pytest.json écrit par tests/conftest.py), ou None."""
    report, _ = read_report("pytest.json")
    if not report or not isinstance(report.get("tests"), dict):
        return None
    tests = report["tests"]
    return {
        "date": report.get("date"),
        "tests": tests,
        "total": len(tests),
        "passed": sum(status == "PASSED" for status in tests.values()),
    }


# --- GitHub Actions --------------------------------------------------------

def github_time(text):
    """« 2026-12-09T02:20:09Z » -> « 09/12/2026 02:20:09 UTC »."""
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").strftime("%d/%m/%Y %H:%M:%S UTC")


def github_link(url):
    """Lien GitHub affiché dans la page : uniquement vers github.com."""
    return url if url.startswith("https://github.com/") else GITHUB_ACTIONS_URL


def github(path):
    if not GITHUB_REPO:
        return None
    url = f"https://api.github.com/repos/{GITHUB_REPO}/{path}"
    if not GITHUB_TOKEN:
        return http_json(url, timeout=4)
    request = urllib.request.Request(url, headers={
        "Accept": "application/vnd.github+json", "User-Agent": "securemail-monitoring",
    })
    request.add_unredirected_header("Authorization", f"Bearer {GITHUB_TOKEN}")
    try:
        with urllib.request.urlopen(request, timeout=4) as response:  # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
            return json.load(response)
    except (OSError, ValueError):
        return None


# Ordre des jobs dans .github/workflows/ci.yml (mot-clé contenu dans le nom du job).
JOB_ORDER = ["Semgrep", "Gitleaks", "Tests", "Trivy", "Security Gate", "ZAP"]

# Rapports de scanners publiés comme artifacts par le pipeline.
ARTIFACT_REPORTS = {
    "semgrep-report": ("Semgrep", "semgrep.json"),
    "gitleaks-report": ("Gitleaks", "gitleaks.json"),
    "trivy-report": ("Trivy", "trivy.json"),
    "zap-report": ("ZAP", "zap.json"),
}
MAX_ARTIFACT_BYTES = 5 * 1024 * 1024
_artifact_cache = {}


def job_rank(name):
    return next((i for i, key in enumerate(JOB_ORDER) if key in name), len(JOB_ORDER))


def duration(start, end):
    if not start or not end:
        return None
    seconds = int(
        (datetime.strptime(end, "%Y-%m-%dT%H:%M:%SZ")
         - datetime.strptime(start, "%Y-%m-%dT%H:%M:%SZ")).total_seconds()
    )
    return f"{seconds // 60} min {seconds % 60:02d} s" if seconds >= 60 else f"{seconds} s"


def artifact_report(artifact):
    """Contenu réel d'un artifact de rapport (nécessite GITHUB_TOKEN), ou None."""
    if not GITHUB_TOKEN or artifact["expired"] or artifact["size"] > MAX_ARTIFACT_BYTES:
        return None
    if artifact["id"] in _artifact_cache:  # un artifact ne change jamais
        return _artifact_cache[artifact["id"]]

    tool, filename = ARTIFACT_REPORTS[artifact["name"]]
    request = urllib.request.Request(
        f"https://api.github.com/repos/{GITHUB_REPO}/actions/artifacts/{artifact['id']}/zip",
        headers={"User-Agent": "securemail-monitoring"},
    )
    # Le jeton n'est pas renvoyé au stockage vers lequel GitHub redirige.
    request.add_unredirected_header("Authorization", f"Bearer {GITHUB_TOKEN}")
    try:
        with urllib.request.urlopen(request, timeout=8) as response:  # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
            data = response.read(MAX_ARTIFACT_BYTES + 1)
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            name = next(n for n in archive.namelist() if n.endswith(filename))
            report = json.loads(archive.read(name).decode("utf-8"))
        _, read = security_gate.SCANNERS[tool]
        findings = read(report)
    except (OSError, ValueError, StopIteration, LookupError, TypeError,
            AttributeError, zipfile.BadZipFile):
        return None

    findings.sort(key=lambda f: security_gate.SEVERITIES.index(f["severity"]))
    result = {
        "tool": tool,
        "findings": findings,
        "blocking": [f for f in findings if f["blocking"]],
        "severities": Counter(f["severity"] for f in findings),
    }
    _artifact_cache[artifact["id"]] = result
    return result


def run_pipeline(run):
    """Jobs, durées, artifacts et rapports réels d'un run GitHub Actions."""
    entry = {
        "id": run["id"],
        "url": github_link(run["html_url"]),
        "title": run["display_title"],
        "branch": run["head_branch"],
        "sha": run["head_sha"][:7],
        "conclusion": run["conclusion"] or run["status"],
        "time": github_time(run["created_at"]),
        "jobs": [],
        "artifacts": [],
        "reports": {},
    }

    jobs = github(f"actions/runs/{run['id']}/jobs")
    for job in sorted((jobs or {}).get("jobs", []), key=lambda j: job_rank(j["name"])):
        entry["jobs"].append({
            "name": job["name"],
            "conclusion": job["conclusion"] or job["status"],
            "duration": duration(job.get("started_at"), job.get("completed_at"))
            if job["conclusion"] != "skipped" else None,
            "failed_steps": [s["name"] for s in job.get("steps", []) if s["conclusion"] == "failure"],
            "gate": "Security Gate" in job["name"],
        })

    artifacts = github(f"actions/runs/{run['id']}/artifacts")
    for artifact in (artifacts or {}).get("artifacts", []):
        if artifact["name"] not in ARTIFACT_REPORTS:
            continue
        item = {
            "id": artifact["id"], "name": artifact["name"],
            "size": artifact["size_in_bytes"], "expired": artifact["expired"],
        }
        entry["artifacts"].append(item)
        if security_gate is not None:
            report = artifact_report(item)
            if report is not None:
                entry["reports"][report["tool"]] = report
    return entry


@cached(900)
def sqli_demo_runs():
    """Runs du pipeline sur les branches demo-sqli-* (scénario d'injection SQL)."""
    branches = github("branches?per_page=100")
    if not isinstance(branches, list):
        return None

    runs = []
    for branch in branches:
        name = branch["name"]
        if not name.startswith("demo-sqli-"):
            continue
        data = github("actions/runs?" + urllib.parse.urlencode({"branch": name, "per_page": 5}))
        for run in (data or {}).get("workflow_runs", []):
            entry = run_pipeline(run)
            title = run["display_title"]
            entry["kind"] = (
                "vulnerable" if title.startswith("DEMO:")
                else "fix" if title.startswith("Revert") else "other"
            )
            entry["patch"] = []
            if run["display_title"].startswith("DEMO:"):
                commit = github(f"commits/{run['head_sha']}")
                for file in (commit or {}).get("files", []):
                    removed = [l[1:].strip() for l in file.get("patch", "").splitlines()
                               if l.startswith("-") and "SELECT" in l]
                    added = [l[1:].strip() for l in file.get("patch", "").splitlines()
                             if l.startswith("+") and "SELECT" in l]
                    if removed or added:
                        entry["patch"].append(
                            {"file": file["filename"], "removed": removed, "added": added}
                        )
            runs.append(entry)
    runs.sort(key=lambda run: run["id"], reverse=True)
    return runs


@cached(900)
def latest_ci_run():
    """Dernier run terminé du pipeline sur main (jobs, artifacts, rapports)."""
    data = github("actions/runs?" + urllib.parse.urlencode(
        {"branch": "main", "status": "completed", "per_page": 1}
    ))
    runs = (data or {}).get("workflow_runs", [])
    return run_pipeline(runs[0]) if runs else None
