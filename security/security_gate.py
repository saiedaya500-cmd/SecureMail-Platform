"""Security Gate : lit les rapports des scanners et accepte ou bloque le pipeline.

Politique de blocage :
  - Gitleaks : tout secret détecté (CRITICAL) ;
  - Semgrep  : gravité HIGH ou CRITICAL ;
  - Trivy    : gravité HIGH ou CRITICAL, si un correctif existe ;
  - ZAP      : gravité HIGH ;
  - un job en échec ou un rapport absent bloque aussi : pas de preuve, pas d'accord.

Usage : python security/security_gate.py <dossier des rapports> [scanners à évaluer]
Exemple : python security/security_gate.py reports Semgrep Gitleaks Trivy
"""
import json
import os
import sys
import time
from collections import Counter
from pathlib import Path

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"]
BLOCKING = {"CRITICAL", "HIGH"}
SEMGREP_LEVELS = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}
ZAP_LEVELS = {"3": "HIGH", "2": "MEDIUM", "1": "LOW", "0": "INFO"}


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


def read_zap(report):
    if not report["site"]:
        raise ValueError("ZAP n'a visité aucune page")

    findings = []
    for site in report["site"]:
        for alert in site["alerts"]:
            severity = ZAP_LEVELS[alert["riskcode"]]
            instances = alert.get("instances") or [{"uri": site.get("@name", "")}]
            findings.append(
                finding("ZAP", severity, alert["name"], instances[0]["uri"], severity in BLOCKING)
            )
    return findings


SCANNERS = {
    "Semgrep": ("semgrep.json", read_semgrep),
    "Gitleaks": ("gitleaks.json", read_gitleaks),
    "Trivy": ("trivy.json", read_trivy),
    "ZAP": ("zap.json", read_zap),
}


def evaluate(reports_dir, jobs, tools):
    """Renvoie les résultats des scanners et les problèmes du pipeline lui-même."""
    findings = []
    problems = [
        f"Job « {name} » : {job['result']}"
        for name, job in jobs.items()
        if job["result"] != "success"
    ]

    for tool in tools:
        filename, read = SCANNERS[tool]
        try:
            report = json.loads((Path(reports_dir) / filename).read_text(encoding="utf-8"))
            findings += read(report)
        except (OSError, ValueError, LookupError, TypeError, AttributeError) as error:
            problems.append(f"Rapport {tool} absent ou illisible ({type(error).__name__})")

    return findings, problems


def is_accepted(findings, problems):
    return not problems and not any(f["blocking"] for f in findings)


def escape(text):
    """Évite qu'une URL d'attaque testée par ZAP casse le tableau."""
    return text.replace("|", "%7C").replace("`", "%60").replace("\n", " ")


def to_markdown(findings, problems, tools):
    blocking = [f for f in findings if f["blocking"]]

    lines = [
        "# Security Gate : " + ("✅ ACCEPTÉ" if is_accepted(findings, problems) else "❌ BLOQUÉ"),
        "",
        "| Scanner | " + " | ".join(SEVERITIES) + " | Bloquants |",
        "|---|" + "---|" * (len(SEVERITIES) + 1),
    ]
    for tool in tools:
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
            f"| {f['severity']} | {f['tool']} | {escape(f['name'])} | `{escape(f['location'])}` |"
            for f in blocking
        ]

    lines += [
        "",
        "Politique : tout secret bloque ; une faille HIGH ou CRITICAL bloque dans le code et dans "
        "l'application ; une dépendance HIGH ou CRITICAL bloque si un correctif existe.",
        "",
    ]
    return "\n".join(lines)


def to_metrics(findings, problems, tools):
    """Résultats au format Prometheus, pour le dashboard de sécurité."""
    lines = ["# TYPE securemail_security_findings gauge"]
    for tool in tools:
        counts = Counter(f["severity"] for f in findings if f["tool"] == tool)
        lines += [
            f'securemail_security_findings{{tool="{tool}",severity="{severity}"}} {counts[severity]}'
            for severity in SEVERITIES
        ]

    lines.append("# TYPE securemail_security_blocking gauge")
    lines += [
        f'securemail_security_blocking{{tool="{tool}"}} '
        f'{sum(f["blocking"] for f in findings if f["tool"] == tool)}'
        for tool in tools
    ]
    lines += [
        "# TYPE securemail_security_gate_accepted gauge",
        f"securemail_security_gate_accepted {int(is_accepted(findings, problems))}",
        "# TYPE securemail_security_scan_timestamp_seconds gauge",
        f"securemail_security_scan_timestamp_seconds {int(time.time())}",
    ]
    return "\n".join(lines) + "\n"


def main(reports_dir, tools=None):
    sys.stdout.reconfigure(encoding="utf-8")
    tools = tools or list(SCANNERS)
    jobs = json.loads(os.environ.get("JOBS") or "{}")
    findings, problems = evaluate(reports_dir, jobs, tools)
    summary = to_markdown(findings, problems, tools)
    print(summary)

    # Résumé affiché par GitHub sur la page du pipeline.
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as file:
            file.write(summary)

    return 0 if is_accepted(findings, problems) else 1


if __name__ == "__main__":
    if len(sys.argv) < 2 or not set(sys.argv[2:]) <= set(SCANNERS):
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1], sys.argv[2:]))
