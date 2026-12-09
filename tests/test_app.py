import re

import app as securemail
import pytest


USER = "aya"
PASSWORD = "SecureMail123!"  # compte de démonstration créé par init_db()


@pytest.fixture
def client(tmp_path, monkeypatch):
    """Client HTTP avec une base temporaire : la vraie base n'est jamais modifiée."""
    monkeypatch.setattr(securemail, "DATABASE", str(tmp_path / "test.db"))
    monkeypatch.setattr(securemail, "recent_attempts", [])
    # Les tests CSRF réactivent cette protection.
    monkeypatch.setitem(securemail.app.config, "WTF_CSRF_ENABLED", False)
    securemail.init_db()
    return securemail.app.test_client()


@pytest.fixture
def logged_in(client):
    response = client.post("/login", data={"username": USER, "password": PASSWORD})
    assert response.status_code == 302
    return client


def add_message(recipient, subject):
    conn = securemail.get_db()
    cursor = conn.execute(
        "INSERT INTO messages (sender, recipient, subject, body, created_at) "
        "VALUES (?, ?, ?, ?, ?)",
        ("test", recipient, subject, "contenu", "2026-01-01 10:00:00"),
    )
    conn.commit()
    conn.close()
    return cursor.lastrowid


@pytest.mark.parametrize(
    "path", ["/", "/inbox", "/message/1", "/compose", "/sent", "/drafts", "/trash", "/monitoring"]
)
def test_pages_require_login(client, path):
    response = client.get(path)
    assert response.status_code == 302
    assert response.location == "/login"


def test_login_opens_inbox(logged_in):
    response = logged_in.get("/inbox")
    assert response.status_code == 200
    assert "Bienvenue sur SecureMail" in response.text


def test_wrong_password_is_rejected(client):
    response = client.post("/login", data={"username": USER, "password": "faux"})
    assert response.status_code == 401
    assert "incorrect" in response.text
    assert client.get("/inbox").status_code == 302


def test_login_resists_sql_injection(client):
    client.post("/login", data={"username": "aya' OR '1'='1' --", "password": "x"})
    assert client.get("/inbox").status_code == 302


def try_login(client, username=USER, password="faux"):
    return client.post("/login", data={"username": username, "password": password})


def test_brute_force_is_blocked(client):
    for _ in range(securemail.MAX_ATTEMPTS_PER_ACCOUNT):
        assert try_login(client).status_code == 401

    # Une fois le compte bloqué, même le bon mot de passe est refusé.
    response = try_login(client, password=PASSWORD)
    assert response.status_code == 429
    assert "Retry-After" in response.headers
    assert client.get("/inbox").status_code == 302


def test_blocked_and_failed_logins_show_the_same_page(client):
    failed = try_login(client)
    for _ in range(securemail.MAX_ATTEMPTS_PER_ACCOUNT):
        blocked = try_login(client)
    assert (failed.status_code, blocked.status_code) == (401, 429)
    assert failed.text == blocked.text


def test_many_usernames_from_one_ip_are_blocked(client):
    for number in range(securemail.MAX_ATTEMPTS_PER_IP):
        assert try_login(client, username=f"user{number}").status_code == 401

    assert try_login(client, username="encore-un").status_code == 429


def test_login_works_again_after_the_window(client, monkeypatch):
    for _ in range(securemail.MAX_ATTEMPTS_PER_ACCOUNT + 1):
        try_login(client)

    monkeypatch.setattr(securemail, "LOGIN_WINDOW", 0)
    assert try_login(client, password=PASSWORD).status_code == 302


def test_successful_login_resets_failures(client):
    for _ in range(2):
        for _ in range(securemail.MAX_ATTEMPTS_PER_ACCOUNT - 1):
            assert try_login(client).status_code == 401
        assert try_login(client, password=PASSWORD).status_code == 302


def test_logout_closes_session(logged_in):
    logged_in.get("/logout")
    assert logged_in.get("/inbox").status_code == 302


def test_sent_message_is_received(logged_in):
    response = logged_in.post(
        "/compose",
        data={"recipient": USER, "subject": "Bonjour", "body": "Premier test"},
    )
    assert response.status_code == 302
    assert "Bonjour" in logged_in.get("/inbox").text


def test_incomplete_message_is_not_saved(logged_in):
    response = logged_in.post(
        "/compose",
        data={"recipient": USER, "subject": "Incomplet", "body": " "},
    )
    assert "obligatoires" in response.text
    assert "Incomplet" not in logged_in.get("/inbox").text


def test_message_of_another_user_is_hidden(logged_in):
    message_id = add_message("autre", "Confidentiel")
    assert logged_in.get(f"/message/{message_id}").status_code == 404
    assert "Confidentiel" not in logged_in.get("/inbox").text


def test_message_content_is_escaped(logged_in):
    message_id = add_message(USER, "<script>alert(1)</script>")
    for path in ("/inbox", f"/message/{message_id}"):
        page = logged_in.get(path).text
        assert "<script>alert(1)" not in page
        assert "&lt;script&gt;alert(1)" in page


def csrf_token(client, path):
    return re.search(r'name="csrf_token" value="([^"]+)"', client.get(path).text)[1]


def test_login_without_csrf_token_is_rejected(client, monkeypatch):
    monkeypatch.setitem(securemail.app.config, "WTF_CSRF_ENABLED", True)
    assert try_login(client, password=PASSWORD).status_code == 400
    assert client.get("/inbox").status_code == 302


def test_message_requires_valid_csrf_token(logged_in, monkeypatch):
    monkeypatch.setitem(securemail.app.config, "WTF_CSRF_ENABLED", True)
    data = {"recipient": USER, "subject": "Jeton", "body": "test"}

    assert logged_in.post("/compose", data=data).status_code == 400
    assert logged_in.post("/compose", data={**data, "csrf_token": "faux"}).status_code == 400
    assert "Jeton" not in logged_in.get("/inbox").text

    data["csrf_token"] = csrf_token(logged_in, "/compose")
    assert logged_in.post("/compose", data=data).status_code == 302
    assert "Jeton" in logged_in.get("/inbox").text


def test_login_form_contains_valid_csrf_token(client, monkeypatch):
    monkeypatch.setitem(securemail.app.config, "WTF_CSRF_ENABLED", True)
    data = {"username": USER, "password": PASSWORD, "csrf_token": csrf_token(client, "/login")}
    assert client.post("/login", data=data).status_code == 302


@pytest.mark.parametrize("path", ["/login", "/inbox", "/inconnue", "/static/style.css"])
def test_security_headers_are_present(client, path):
    headers = client.get(path).headers
    assert "default-src 'self'" in headers["Content-Security-Policy"]
    assert headers["X-Frame-Options"] == "DENY"
    assert headers["X-Content-Type-Options"] == "nosniff"


def test_metrics_are_exposed(client):
    client.get("/login")
    response = client.get("/metrics")
    assert response.status_code == 200
    assert "flask_http_request_total" in response.text
    assert "securemail_info" in response.text


def add_message_from(sender, recipient, subject):
    conn = securemail.get_db()
    cursor = conn.execute(
        "INSERT INTO messages (sender, recipient, subject, body, created_at) "
        "VALUES (?, ?, ?, ?, ?)",
        (sender, recipient, subject, "contenu", "2026-01-01 10:00:00"),
    )
    conn.commit()
    conn.close()
    return cursor.lastrowid


def is_read(message_id):
    conn = securemail.get_db()
    value = conn.execute("SELECT is_read FROM messages WHERE id = ?", (message_id,)).fetchone()[0]
    conn.close()
    return value


@pytest.mark.parametrize("path", ["/inbox", "/sent", "/drafts", "/trash", "/monitoring"])
def test_webmail_pages_render(logged_in, path):
    page = logged_in.get(path)
    assert page.status_code == 200
    for label in ("Réception", "Envoyés", "Brouillons", "Corbeille", "Monitoring", "Déconnexion"):
        assert label in page.text
    assert "System Operational" in page.text


def test_demo_data_is_seeded_once(client):
    securemail.init_db()
    conn = securemail.get_db()
    count = conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0]
    conn.close()
    assert count == len(securemail.DEMO_MESSAGES) + 1


def test_inbox_shows_summary_and_unread(logged_in):
    page = logged_in.get("/inbox").text
    assert "Messages reçus" in page and "Non lus" in page
    assert "Alertes sécurité" in page and "État système" in page
    assert 'class="mail unread"' in page


def test_opening_a_message_marks_it_read(logged_in):
    message_id = add_message(USER, "Lecture")
    assert is_read(message_id) == 0
    assert logged_in.get(f"/message/{message_id}").status_code == 200
    assert is_read(message_id) == 1

    assert logged_in.post(f"/message/{message_id}/unread").status_code == 302
    assert is_read(message_id) == 0


def test_sent_folder_lists_sent_messages(logged_in):
    response = logged_in.post(
        "/compose", data={"recipient": "sami", "subject": "Envoi sortant", "body": "texte"}
    )
    assert response.location == "/sent"
    assert "Envoi sortant" in logged_in.get("/sent").text
    assert "Envoi sortant" not in logged_in.get("/inbox").text

    # L'expéditeur peut ouvrir son message envoyé.
    message_id = add_message_from(USER, "sami", "Copie envoyée")
    assert logged_in.get(f"/message/{message_id}").status_code == 200


def test_draft_can_be_saved_edited_and_sent(logged_in):
    response = logged_in.post(
        "/compose", data={"recipient": "", "subject": "Mon projet", "body": "", "action": "draft"}
    )
    assert response.location == "/drafts"
    assert "Mon projet" in logged_in.get("/drafts").text

    conn = securemail.get_db()
    draft_id = conn.execute("SELECT id FROM drafts WHERE subject = 'Mon projet'").fetchone()[0]
    conn.close()

    assert "Mon projet" in logged_in.get(f"/compose?draft={draft_id}").text

    logged_in.post("/compose", data={
        "draft": draft_id, "recipient": USER, "subject": "Mon projet", "body": "fini",
    })
    assert "Mon projet" not in logged_in.get("/drafts").text
    assert "Mon projet" in logged_in.get("/inbox").text


def test_empty_draft_is_refused(logged_in):
    response = logged_in.post("/compose", data={"action": "draft"})
    assert "vide" in response.text


def test_draft_can_be_deleted(logged_in):
    conn = securemail.get_db()
    draft_id = conn.execute("SELECT id FROM drafts WHERE owner = ?", (USER,)).fetchone()[0]
    conn.close()
    assert logged_in.post(f"/drafts/{draft_id}/delete").status_code == 302
    assert logged_in.post(f"/drafts/{draft_id}/delete").status_code == 404


def test_message_goes_to_trash_and_back(logged_in):
    message_id = add_message(USER, "A jeter")

    assert logged_in.post(f"/message/{message_id}/delete").status_code == 302
    assert "A jeter" not in logged_in.get("/inbox").text
    assert "A jeter" in logged_in.get("/trash").text

    assert logged_in.post(f"/message/{message_id}/restore").status_code == 302
    assert "A jeter" in logged_in.get("/inbox").text
    assert "A jeter" not in logged_in.get("/trash").text


def test_purged_message_disappears(logged_in):
    message_id = add_message(USER, "Definitif")
    # Suppression définitive possible seulement depuis la corbeille.
    assert logged_in.post(f"/message/{message_id}/purge").status_code == 404
    logged_in.post(f"/message/{message_id}/delete")
    assert logged_in.post(f"/message/{message_id}/purge").status_code == 302
    assert "Definitif" not in logged_in.get("/trash").text
    assert logged_in.get(f"/message/{message_id}").status_code == 404


def test_cannot_change_message_of_another_user(logged_in):
    message_id = add_message_from("autre", "quelquun", "Prive")
    for action in ("delete", "restore", "purge", "unread"):
        assert logged_in.post(f"/message/{message_id}/{action}").status_code == 404


def test_delete_requires_csrf_token(logged_in, monkeypatch):
    message_id = add_message(USER, "Protege")
    monkeypatch.setitem(securemail.app.config, "WTF_CSRF_ENABLED", True)
    assert logged_in.post(f"/message/{message_id}/delete").status_code == 400
    assert "Protege" in logged_in.get("/inbox").text


def test_monitoring_portal_links(logged_in):
    page = logged_in.get("/monitoring").text
    for name in ("Application Monitoring", "Logs &amp; Traces", "Security Dashboard", "Prometheus", "Mailpit"):
        assert name in page
    assert "/d/securemail-app-monitoring" in page


def test_status_is_degraded_when_prometheus_is_unreachable(monkeypatch):
    monkeypatch.setattr(securemail, "PROMETHEUS_URL", "http://127.0.0.1:9")
    monkeypatch.setitem(securemail.status_cache, "value", None)
    status = securemail.system_status()
    assert not status["ok"]
    assert "Prometheus" in status["problems"]
    monkeypatch.setitem(securemail.status_cache, "value", None)


def test_new_pages_are_counted_in_metrics(logged_in):
    logged_in.get("/sent")
    assert 'path="/sent"' in logged_in.get("/metrics").text


def test_summary_api_returns_folder_counts(client):
    assert client.get("/api/summary").status_code == 401
    try_login(client, password=PASSWORD)
    data = client.get("/api/summary").get_json()
    assert data["counts"]["inbox"] == len([m for m in securemail.DEMO_MESSAGES if m[1] == USER]) + 1
    assert data["counts"]["drafts"] == 1
    assert data["status"]["label"] == "System Operational"


def test_compose_page_does_not_depend_on_mailbox_state(logged_in):
    # Les scanners DAST comparent deux réponses : elles doivent être identiques.
    before = logged_in.get("/compose?subject=Test").text
    add_message(USER, "Nouveau")
    assert logged_in.get("/compose?subject=Test").text == before


# --- Page Monitoring : attaques & tests de sécurité ------------------------

import json  # noqa: E402

import security_evidence  # noqa: E402

SCENARIO_KEYS = ["bruteforce", "sqli", "xss", "csrf", "idor", "gitleaks", "trivy", "zap"]


@pytest.fixture
def reports(tmp_path, monkeypatch):
    """Dossier de rapports temporaire ; aucune source externe (Loki, GitHub...)."""
    folder = tmp_path / "reports"
    folder.mkdir()
    monkeypatch.setattr(security_evidence, "REPORTS_DIR", folder)
    for name in ("LOKI_URL", "MAILPIT_URL", "GITHUB_REPO"):
        monkeypatch.setattr(security_evidence, name, "")
    security_evidence.clear_cache()
    yield folder
    security_evidence.clear_cache()


def scenario(key):
    return next(s for s in securemail.build_scenarios() if s["key"] == key)


def test_monitoring_shows_attack_section(logged_in, reports):
    page = logged_in.get("/monitoring").text
    assert "Attaques & tests de sécurité" in page
    assert "Derniers événements de sécurité" in page
    for name in ("Brute Force", "SQL Injection", "XSS", "CSRF", "IDOR", "Gitleaks", "Trivy", "OWASP ZAP"):
        assert name in page
    assert page.count("Voir la preuve") == len(SCENARIO_KEYS)


@pytest.mark.parametrize("key", SCENARIO_KEYS)
def test_proof_pages_render(logged_in, reports, key):
    assert logged_in.get(f"/monitoring/proof/{key}").status_code == 200


def test_unknown_proof_is_404(logged_in, reports):
    assert logged_in.get("/monitoring/proof/inconnu").status_code == 404


def test_missing_reports_point_to_github_actions(logged_in, reports):
    for key in ("gitleaks", "trivy", "zap", "sqli"):
        assert "Preuve disponible dans GitHub Actions" in scenario(key)["note"]
        assert scenario(key)["count"] is None


def test_scanner_cards_read_real_reports(logged_in, reports):
    (reports / "gitleaks.json").write_text("[]")
    (reports / "zap.json").write_text(json.dumps({"site": [{"@name": "x", "alerts": [
        {"riskcode": "1", "name": "Header manquant", "instances": [{"uri": "http://x/login"}]},
    ]}]}))
    (reports / "trivy.json").write_text(json.dumps({"Results": [{"Vulnerabilities": [
        {"Severity": "HIGH", "VulnerabilityID": "CVE-1", "PkgName": "lib",
         "InstalledVersion": "1", "FixedVersion": "2"},
    ]}]}))

    assert scenario("gitleaks")["status"] == "PASS" and scenario("gitleaks")["count"] == 0
    assert scenario("zap")["status"] == "PASS" and scenario("zap")["count"] == 1
    assert scenario("trivy")["status"] == "DETECTED" and scenario("trivy")["count"] == 1
    assert "CVE-1" in logged_in.get("/monitoring/proof/trivy").text


def test_protections_use_real_test_results(logged_in, reports):
    (reports / "pytest.json").write_text(json.dumps({"date": "2026-12-09 08:00:00 UTC", "tests": {
        "test_message_content_is_escaped": "PASSED",
        "test_security_headers_are_present[/login]": "PASSED",
    }}))
    xss = scenario("xss")
    assert xss["status"] == "PROTECTED"
    assert "validée par tests automatisés" in xss["note"]
    assert "test_security_headers_are_present[/login]" in logged_in.get("/monitoring/proof/xss").text


def test_without_evidence_no_attack_is_invented(logged_in, reports):
    for key in ("xss", "csrf", "idor"):
        assert scenario(key)["status"] == "INCONNU"


def test_loki_events_drive_brute_force_card(logged_in, reports, monkeypatch):
    events = [
        {"timestamp": 2, "time": "t2", "event": "login_blocked", "ip": "10.0.0.9",
         "username": "aya", "path": "/login", "trace_id": "abc"},
        {"timestamp": 1, "time": "t1", "event": "login_failed", "ip": "10.0.0.9",
         "username": "aya", "path": "/login", "trace_id": "def"},
    ]
    monkeypatch.setattr(security_evidence, "loki_events", lambda: events)
    card = scenario("bruteforce")
    assert card["status"] == "BLOCKED" and card["count"] == 2
    assert "10.0.0.9" in logged_in.get("/monitoring").text
    assert "login_blocked" in logged_in.get("/monitoring/proof/bruteforce").text


def test_csrf_rejection_is_logged(logged_in, monkeypatch, caplog):
    monkeypatch.setitem(securemail.app.config, "WTF_CSRF_ENABLED", True)
    with caplog.at_level("WARNING"):
        assert logged_in.post("/compose", data={"recipient": USER}).status_code == 400
    assert "csrf_rejected" in caplog.text


def test_idor_attempt_is_logged(logged_in, caplog):
    message_id = add_message("autre", "Secret")
    with caplog.at_level("WARNING"):
        assert logged_in.get(f"/message/{message_id}").status_code == 404
    assert "idor_blocked" in caplog.text


def test_huge_identifiers_return_404(logged_in):
    huge = 10**40
    assert logged_in.get(f"/message/{huge}").status_code == 404
    assert logged_in.get(f"/compose?draft={huge}").status_code == 404


def fake_run(kind, gate, deploy):
    jobs = [
        {"name": "SAST (Semgrep)", "conclusion": "success", "duration": "28 s",
         "failed_steps": [], "gate": False},
        {"name": "Security Gate", "conclusion": gate, "duration": "6 s",
         "failed_steps": ["Appliquer la politique de blocage"] if gate == "failure" else [], "gate": True},
        {"name": "Déploiement de test + DAST (ZAP)", "conclusion": deploy,
         "duration": None, "failed_steps": [], "gate": False},
    ]
    return {
        "id": 1 if kind == "vulnerable" else 2, "kind": kind,
        "url": "https://github.com/exemple/run", "title": kind, "branch": "demo-sqli-x",
        "sha": "abc1234", "conclusion": gate, "time": "09/12/2026 02:20:09 UTC",
        "jobs": jobs, "patch": [{"file": "app/app.py", "removed": ['"SELECT ... = ?",'],
                                "added": ["f-string SELECT {username}"]}],
        "artifacts": [{"id": 9, "name": "semgrep-report", "size": 1741, "expired": False}],
        "reports": {},
    }


def test_sqli_proof_shows_both_pipelines(logged_in, reports, monkeypatch):
    runs = [fake_run("fix", "success", "success"), fake_run("vulnerable", "failure", "skipped")]
    monkeypatch.setattr(security_evidence, "sqli_demo_runs", lambda: runs)
    page = logged_in.get("/monitoring/proof/sqli").text
    assert "Security Gate — BLOCKED" in page
    assert "Security Gate — ACCEPTED" in page
    assert "SKIPPED" in page
    assert "Code sécurisé → Code volontairement vulnérable" in page
    assert "semgrep-report" in page and "GITHUB_TOKEN" in page
    assert page.count("Voir le run complet sur GitHub Actions") == 2


def test_csrf_token_is_stable_within_a_session(logged_in, monkeypatch):
    # Une page identique ne doit pas changer d'une seconde à l'autre (faux positifs ZAP).
    monkeypatch.setitem(securemail.app.config, "WTF_CSRF_ENABLED", True)
    first = csrf_token(logged_in, "/compose")
    real_time = securemail.time.time
    monkeypatch.setattr("itsdangerous.timed.time.time", lambda: real_time() + 5)
    assert csrf_token(logged_in, "/compose") == first

    data = {"recipient": USER, "subject": "Stable", "body": "ok", "csrf_token": first}
    assert logged_in.post("/compose", data=data).status_code == 302


def test_monitoring_lists_browser_addresses_of_targets(logged_in, reports):
    page = logged_in.get("/monitoring").text
    assert "http://cadvisor:8080/metrics" in page
    assert 'href="http://localhost:8080/metrics"' in page
    assert 'href="http://localhost:9091/metrics"' in page
