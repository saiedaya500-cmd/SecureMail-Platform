"""Security Gate : lit les rapports des scanners et accepte ou bloque le pipeline.

Politique de blocage :
  - Gitleaks : tout secret détecté (CRITICAL) ;
  - Semgrep  : gravité HIGH ou CRITICAL ;
  - Trivy    : gravité HIGH ou CRITICAL, si un correctif existe ;
  - un job en échec ou un rapport absent bloque aussi : pas de preuve, pas d'accord.

Usage : python security/security_gate.py <dossier des rapports>
"""
import json
import os
import sys
from collections import Counter
from pathlib import Path

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
BLOCKING = {"CRITICAL", "HIGH"}
SEMGREP_LEVELS = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}


def finding(tool, severity, name, location, blocking):
    return {
        "tool": tool,
        "severity": severity if severity in SEVERITIES else "UNKNOWN",
        "name": name,
        "location": location,
        "blocking": blocking,
    }


def read_gitleaks(report):
    return [
        finding("Gitleaks", "CRITICAL", leak["RuleID"], f"{leak['File']}:{leak['StartLine']}", True)
        for leak in report
    ]


def read_semgrep(report):
    findings = []
    for result in report["results"]:
        level = result["extra"]["severity"].upper()
        severity = SEMGREP_LEVELS.get(level, level)
        # Une gravité inconnue bloque, par prudence.
        blocking = severity in BLOCKING or severity not in SEVERITIES
        location = f"{result['path']}:{result['start']['line']}"
        findings.append(
            finding("Semgrep", severity, result["check_id"].split(".")[-1], location, blocking)
        )
    return findings


def read_trivy(report):
    findings = []
    for target in report["Results"]:
        for vuln in target.get("Vulnerabilities") or []:
            severity = vuln["Severity"]
            fixed = vuln.get("FixedVersion")
            location = f"{vuln['PkgName']} {vuln['InstalledVersion']}"
            if fixed:
                location += f" (corrigé en {fixed})"
            blocking = severity in BLOCKING and bool(fixed)
            findings.append(
                finding("Trivy", severity, vuln["VulnerabilityID"], location, blocking)
            )
    return findings


SCANNERS = {
    "Semgrep": ("semgrep.json", read_semgrep),
    "Gitleaks": ("gitleaks.json", read_gitleaks),
    "Trivy": ("trivy.json", read_trivy),
}


def evaluate(reports_dir, jobs):
    """Renvoie les résultats des scanners et les problèmes du pipeline lui-même."""
    findings = []
    problems = [
        f"Job « {name} » : {job['result']}"
        for name, job in jobs.items()
        if job["result"] != "success"
    ]

    for tool, (filename, read) in SCANNERS.items():
        try:
            report = json.loads((Path(reports_dir) / filename).read_text(encoding="utf-8"))
            findings += read(report)
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
            problems.append(f"Rapport {tool} absent ou illisible ({type(error).__name__})")

    return findings, problems


def to_markdown(findings, problems):
    blocking = [f for f in findings if f["blocking"]]
    accepted = not blocking and not problems

    lines = [
        "# Security Gate : " + ("✅ ACCEPTÉ" if accepted else "❌ BLOQUÉ"),
        "",
        "| Scanner | " + " | ".join(SEVERITIES) + " | Bloquants |",
        "|---|" + "---|" * (len(SEVERITIES) + 1),
    ]
    for tool in SCANNERS:
        own = [f for f in findings if f["tool"] == tool]
        counts = Counter(f["severity"] for f in own)
        cells = [str(counts[severity]) for severity in SEVERITIES]
        cells.append(str(sum(f["blocking"] for f in own)))
        lines.append(f"| {tool} | " + " | ".join(cells) + " |")

    if problems:
        lines += ["", "## Contrôles incomplets ou en échec", ""]
        lines += [f"- {problem}" for problem in problems]

    if blocking:
        blocking.sort(key=lambda f: SEVERITIES.index(f["severity"]))
        lines += ["", "## À corriger", "", "| Gravité | Scanner | Problème | Emplacement |", "|---|---|---|---|"]
        lines += [
            f"| {f['severity']} | {f['tool']} | {f['name']} | `{f['location']}` |"
            for f in blocking
        ]

    lines += [
        "",
        "Politique : tout secret bloque ; une faille HIGH ou CRITICAL dans le code bloque ; "
        "une dépendance HIGH ou CRITICAL bloque si un correctif existe.",
        "",
    ]
    return "\n".join(lines)


def main(reports_dir):
    sys.stdout.reconfigure(encoding="utf-8")
    jobs = json.loads(os.environ.get("JOBS") or "{}")
    findings, problems = evaluate(reports_dir, jobs)
    summary = to_markdown(findings, problems)
    print(summary)

    # Résumé affiché par GitHub sur la page du pipeline.
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as file:
            file.write(summary)

    return 1 if problems or any(f["blocking"] for f in findings) else 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1]))
