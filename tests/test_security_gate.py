import json

import pytest
import security_gate


def semgrep(severity):
    return {"results": [{
        "check_id": "python.flask.regle-test",
        "path": "app/app.py",
        "start": {"line": 10},
        "extra": {"severity": severity},
    }]}


def trivy(severity, fixed):
    return {"Results": [{"Vulnerabilities": [{
        "VulnerabilityID": "CVE-TEST",
        "PkgName": "paquet",
        "InstalledVersion": "1.0",
        "FixedVersion": fixed,
        "Severity": severity,
    }]}]}


@pytest.fixture
def run_gate(tmp_path, monkeypatch):
    """Lance le gate avec des rapports vides, sauf ceux donnés par le test."""
    def run(jobs=None, **changes):
        reports = {"semgrep": {"results": []}, "gitleaks": [], "trivy": {"Results": []}, **changes}
        for name, content in reports.items():
            if content is not None:
                (tmp_path / f"{name}.json").write_text(json.dumps(content), encoding="utf-8")
        monkeypatch.setenv("JOBS", json.dumps(jobs or {"test": {"result": "success"}}))
        monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(tmp_path / "summary.md"))
        code = security_gate.main(tmp_path)
        return code, (tmp_path / "summary.md").read_text(encoding="utf-8")
    return run


def test_clean_reports_are_accepted(run_gate):
    code, summary = run_gate()
    assert code == 0
    assert "ACCEPTÉ" in summary


@pytest.mark.parametrize("severity, expected", [
    ("ERROR", 1), ("CRITICAL", 1), ("HIGH", 1), ("INCONNU", 1),
    ("WARNING", 0), ("MEDIUM", 0), ("INFO", 0),
])
def test_code_findings_follow_severity(run_gate, severity, expected):
    assert run_gate(semgrep=semgrep(severity))[0] == expected


@pytest.mark.parametrize("severity, fixed, expected", [
    ("CRITICAL", "1.1", 1), ("HIGH", "1.1", 1),
    ("CRITICAL", "", 0), ("HIGH", "", 0), ("MEDIUM", "1.1", 0),
])
def test_dependencies_block_only_when_serious_and_fixable(run_gate, severity, fixed, expected):
    assert run_gate(trivy=trivy(severity, fixed))[0] == expected


def test_any_secret_blocks(run_gate):
    code, summary = run_gate(gitleaks=[{"RuleID": "cle", "File": "config.py", "StartLine": 3}])
    assert code == 1
    assert "config.py:3" in summary


@pytest.mark.parametrize("report", ["semgrep", "gitleaks", "trivy"])
def test_missing_report_blocks(run_gate, report):
    code, summary = run_gate(**{report: None})
    assert code == 1
    assert "absent ou illisible" in summary


@pytest.mark.parametrize("result", ["failure", "cancelled", "skipped"])
def test_unsuccessful_job_blocks(run_gate, result):
    assert run_gate(jobs={"test": {"result": result}})[0] == 1
