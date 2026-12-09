"""Enregistre le résultat de chaque test dans reports/pytest.json.

La page Monitoring de SecureMail lit ce fichier pour afficher les preuves
des protections validées par les tests (XSS, CSRF, IDOR...).
"""
import json
from datetime import datetime, timezone
from pathlib import Path

REPORT = Path(__file__).resolve().parent.parent / "reports" / "pytest.json"
results = {}


def pytest_runtest_logreport(report):
    name = report.nodeid.split("::")[-1]
    if report.failed:
        results[name] = "FAILED"
    elif report.when == "call" and report.passed:
        results.setdefault(name, "PASSED")
    elif report.skipped:
        results[name] = "SKIPPED"


def pytest_sessionfinish(session, exitstatus):
    if not results:
        return
    try:
        REPORT.parent.mkdir(exist_ok=True)
        REPORT.write_text(json.dumps({
            "date": datetime.now(timezone.utc).strftime("%d/%m/%Y %H:%M:%S UTC"),
            "tests": results,
        }, indent=1), encoding="utf-8")
    except OSError:
        pass  # dossier en lecture seule : le rapport est simplement ignoré
