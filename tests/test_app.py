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


@pytest.mark.parametrize("path", ["/", "/inbox", "/message/1", "/compose"])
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
        data={"recipient": USER, "subject": "Brouillon", "body": " "},
    )
    assert "obligatoires" in response.text
    assert "Brouillon" not in logged_in.get("/inbox").text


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
