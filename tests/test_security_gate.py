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


def zap(riskcode):
    return {"site": [{"alerts": [{
        "name": "Alerte test",
        "riskcode": riskcode,
        "instances": [{"uri": "http://test/inbox?q=a|b"}],
    }]}]}


@pytest.fixture
def run_gate(tmp_path, monkeypatch):
    """Lance le gate avec des rapports vides, sauf ceux donnés par le test."""
    def run(jobs=None, tools=None, **changes):
        reports = {
            "semgrep": {"results": []},
            "gitleaks": [],
            "trivy": {"Results": []},
            "zap": {"site": [{"alerts": []}]},
            **changes,
        }
        for name, content in reports.items():
            if content is not None:
                (tmp_path / f"{name}.json").write_text(json.dumps(content), encoding="utf-8")
        monkeypatch.setenv("JOBS", json.dumps(jobs or {"test": {"result": "success"}}))
        monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(tmp_path / "summary.md"))
        code = security_gate.main(tmp_path, tools)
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


@pytest.mark.parametrize("riskcode, expected", [("3", 1), ("2", 0), ("1", 0), ("0", 0)])
def test_only_high_zap_alerts_block(run_gate, riskcode, expected):
    assert run_gate(zap=zap(riskcode))[0] == expected


def test_zap_without_visited_page_blocks(run_gate):
    assert run_gate(zap={"site": []})[0] == 1


def test_any_secret_blocks(run_gate):
    code, summary = run_gate(gitleaks=[{"RuleID": "cle", "File": "config.py", "StartLine": 3}])
    assert code == 1
    assert "config.py:3" in summary


@pytest.mark.parametrize("report", ["semgrep", "gitleaks", "trivy", "zap"])
def test_missing_report_blocks(run_gate, report):
    code, summary = run_gate(**{report: None})
    assert code == 1
    assert "absent ou illisible" in summary


def test_only_selected_tools_are_evaluated(run_gate):
    assert run_gate(tools=["Semgrep", "Gitleaks", "Trivy"], zap=None)[0] == 0


@pytest.mark.parametrize("result", ["failure", "cancelled", "skipped"])
def test_unsuccessful_job_blocks(run_gate, result):
    assert run_gate(jobs={"test": {"result": result}})[0] == 1


def test_metrics_describe_the_decision():
    findings = security_gate.read_semgrep(semgrep("ERROR"))
    metrics = security_gate.to_metrics(findings, [], ["Semgrep"])
    assert 'securemail_security_findings{tool="Semgrep",severity="HIGH"} 1' in metrics
    assert 'securemail_security_blocking{tool="Semgrep"} 1' in metrics
    assert "securemail_security_gate_accepted 0" in metrics
