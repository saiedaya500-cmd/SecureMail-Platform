import logging
import os
import secrets
import sqlite3
import threading
import time
from datetime import datetime

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    session,
    abort,
)
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import generate_password_hash, check_password_hash
from prometheus_client import Counter
from prometheus_flask_exporter import PrometheusMetrics

from observability import TracedConnection, log_event, setup_observability, tracer


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE = os.environ.get("DATABASE_PATH") or os.path.join(BASE_DIR, "securemail.db")

app = Flask(__name__)
setup_observability(app)

# La clé vient de l'environnement (fichier .env avec Docker Compose).
# Sans elle, une clé aléatoire est créée : les sessions sont perdues au redémarrage.
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)

# Protection CSRF : chaque formulaire POST doit contenir un jeton lié à la session.
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["WTF_CSRF_TIME_LIMIT"] = None  # le jeton reste valable toute la session
CSRFProtect(app)

# Expose automatiquement /metrics pour Prometheus.
metrics = PrometheusMetrics(app)

metrics.info(
    "securemail_info",
    "Informations sur l'application SecureMail",
    version="1.0.0",
)

login_attempts = Counter(
    "securemail_login_attempts_total",
    "Tentatives de connexion par résultat",
    ["result"],
)

# Les séries existent dès le démarrage, même sans tentative.
for result in ("success", "failed", "blocked"):
    login_attempts.labels(result)


# Protection contre le brute force.
LOGIN_WINDOW = 300  # secondes
MAX_ATTEMPTS_PER_ACCOUNT = 5  # même adresse IP et même utilisateur
MAX_ATTEMPTS_PER_IP = 20  # même adresse IP, tous utilisateurs confondus

# Conservé en mémoire : remis à zéro au redémarrage de l'application.
recent_attempts = []
attempts_lock = threading.Lock()


@app.after_request
def add_security_headers(response):
    """Ajoute les en-têtes de sécurité signalés par OWASP ZAP."""
    # Le navigateur ne charge que nos propres fichiers : un script injecté est bloqué.
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; object-src 'none'; base-uri 'none'; "
        "form-action 'self'; frame-ancestors 'none'"
    )
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Permissions-Policy"] = "camera=(), geolocation=(), microphone=()"
    return response


def register_attempt(ip, username):
    """Enregistre la tentative, ou renvoie False si la limite est atteinte.

    Le contrôle et l'enregistrement se font sous le même verrou, avant la
    vérification du mot de passe : des requêtes simultanées ne peuvent pas
    dépasser la limite.
    """
    now = time.monotonic()

    with attempts_lock:
        recent_attempts[:] = [
            attempt for attempt in recent_attempts
            if now - attempt[0] < LOGIN_WINDOW
        ]

        from_ip = [a for a in recent_attempts if a[1] == ip]
        on_account = [a for a in from_ip if a[2] == username]

        if (
            len(from_ip) >= MAX_ATTEMPTS_PER_IP
            or len(on_account) >= MAX_ATTEMPTS_PER_ACCOUNT
        ):
            return False

        recent_attempts.append((now, ip, username))
        return True


def clear_attempts(ip, username):
    """Oublie les échecs d'un compte après une connexion réussie."""
    with attempts_lock:
        recent_attempts[:] = [
            a for a in recent_attempts if a[1:] != (ip, username)
        ]


def get_db():
    conn = sqlite3.connect(DATABASE, factory=TracedConnection)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()

    # Table des utilisateurs.
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL
        )
        """
    )

    # Table des messages.
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sender TEXT NOT NULL,
            recipient TEXT NOT NULL,
            subject TEXT NOT NULL,
            body TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )

    # Création du compte de démonstration.
    existing_user = conn.execute(
        "SELECT id FROM users WHERE username = ?",
        ("aya",),
    ).fetchone()

    if existing_user is None:
        conn.execute(
            "INSERT INTO users (username, password) VALUES (?, ?)",
            (
                "aya",
                generate_password_hash("SecureMail123!"),
            ),
        )

        conn.execute(
            """
            INSERT INTO messages
            (sender, recipient, subject, body, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                "admin@securemail.local",
                "aya",
                "Bienvenue sur SecureMail",
                "Votre plateforme SecureMail fonctionne correctement.",
                datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            ),
        )

    conn.commit()
    conn.close()


@app.route("/")
def index():
    if "user" not in session:
        return redirect(url_for("login"))

    return redirect(url_for("inbox"))


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not register_attempt(request.remote_addr, username):
            login_attempts.labels("blocked").inc()
            log_event("login_blocked", logging.WARNING, username=username, ip=request.remote_addr)
            error = "Trop de tentatives. Réessayez dans quelques minutes."

            return (
                render_template("login.html", error=error),
                429,
                {"Retry-After": str(LOGIN_WINDOW)},
            )

        conn = get_db()

        user = conn.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,),
        ).fetchone()

        conn.close()

        with tracer.start_as_current_span("verify_password"):
            valid = user is not None and check_password_hash(user["password"], password)

        if valid:
            clear_attempts(request.remote_addr, username)
            login_attempts.labels("success").inc()
            log_event("login_success", username=username, ip=request.remote_addr)
            session["user"] = username
            return redirect(url_for("inbox"))

        login_attempts.labels("failed").inc()
        log_event("login_failed", logging.WARNING, username=username, ip=request.remote_addr)
        error = "Nom d'utilisateur ou mot de passe incorrect."

        return render_template("login.html", error=error), 401

    return render_template("login.html", error=error)


@app.route("/inbox")
def inbox():
    if "user" not in session:
        return redirect(url_for("login"))

    conn = get_db()

    messages = conn.execute(
        """
        SELECT *
        FROM messages
        WHERE recipient = ?
        ORDER BY id DESC
        """,
        (session["user"],),
    ).fetchall()

    conn.close()

    return render_template(
        "inbox.html",
        messages=messages,
        username=session["user"],
    )


@app.route("/message/<int:message_id>")
def message(message_id):
    if "user" not in session:
        return redirect(url_for("login"))

    conn = get_db()

    msg = conn.execute(
        """
        SELECT *
        FROM messages
        WHERE id = ? AND recipient = ?
        """,
        (message_id, session["user"]),
    ).fetchone()

    conn.close()

    if msg is None:
        abort(404)

    return render_template(
        "message.html",
        message=msg,
    )


@app.route("/compose", methods=["GET", "POST"])
def compose():
    if "user" not in session:
        return redirect(url_for("login"))

    error = None

    if request.method == "POST":
        recipient = request.form.get("recipient", "").strip()
        subject = request.form.get("subject", "").strip()
        body = request.form.get("body", "").strip()

        if not recipient or not subject or not body:
            error = "Tous les champs sont obligatoires."

        else:
            conn = get_db()

            conn.execute(
                """
                INSERT INTO messages
                (sender, recipient, subject, body, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    session["user"],
                    recipient,
                    subject,
                    body,
                    datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                ),
            )

            conn.commit()
            conn.close()

            return redirect(url_for("inbox"))

    return render_template(
        "compose.html",
        error=error,
    )


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


if __name__ == "__main__":
    init_db()

    # Les requêtes sont déjà enregistrées en JSON par observability.py.
    logging.getLogger("werkzeug").setLevel(logging.WARNING)

    # 0.0.0.0 est nécessaire dans Docker : avec 127.0.0.1, l'application
    # serait inaccessible depuis l'extérieur du conteneur.
    app.run(  # nosemgrep: python.flask.security.audit.app-run-param-config.avoid_app_run_with_bad_host
        host="0.0.0.0",
        port=5000,
        debug=False,
    )