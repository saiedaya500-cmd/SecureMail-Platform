import json
import logging
import os
import secrets
import sqlite3
import threading
import time
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    session,
    abort,
    flash,
)
from flask_wtf.csrf import CSRFError, CSRFProtect, generate_csrf
from itsdangerous import TimestampSigner, URLSafeTimedSerializer
from werkzeug.exceptions import NotFound
from werkzeug.security import generate_password_hash, check_password_hash
from prometheus_client import REGISTRY, Counter
from prometheus_flask_exporter import PrometheusMetrics

import security_evidence as evidence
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


class StableTimestampSigner(TimestampSigner):
    """Horodatage fixe : le jeton signé ne change pas d'une seconde à l'autre."""

    def get_timestamp(self):
        return 0


def stable_csrf_token():
    """Jeton CSRF identique pour toute la session.

    Flask-WTF signe le jeton avec l'heure à la seconde près : deux pages identiques
    demandées à une seconde d'écart diffèrent, et ZAP prend cette différence pour
    une injection SQL. Le jeton n'expire pas (WTF_CSRF_TIME_LIMIT = None), donc
    l'horodatage n'apporte rien ; le jeton reste secret, signé avec SECRET_KEY et
    lié à la session, et il est vérifié par Flask-WTF exactement comme avant.
    """
    generate_csrf()  # crée le secret de session si besoin
    serializer = URLSafeTimedSerializer(
        app.config.get("WTF_CSRF_SECRET_KEY") or app.secret_key,
        salt="wtf-csrf-token",
        signer=StableTimestampSigner,
    )
    return serializer.dumps(session[app.config.get("WTF_CSRF_FIELD_NAME", "csrf_token")])


app.jinja_env.globals["csrf_token"] = stable_csrf_token
# Flask-WTF injecte aussi csrf_token par un context processor : celui-ci passe après.
app.context_processor(lambda: {"csrf_token": stable_csrf_token})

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

# Même message pour un mot de passe faux (401) et un blocage (429) : la page ne
# varie pas selon l'état du limiteur (recommandation OWASP, et pas de faux
# positif « SQL injection » de ZAP qui compare deux réponses successives).
# Le blocage reste signalé par le code HTTP 429 et l'en-tête Retry-After.
LOGIN_ERROR = (
    "Connexion refusée : identifiants incorrects ou trop de tentatives. "
    f"Après {MAX_ATTEMPTS_PER_ACCOUNT} échecs, réessayez dans {LOGIN_WINDOW // 60} minutes."
)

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


@app.errorhandler(CSRFError)
def csrf_rejected(error):
    log_event(
        "csrf_rejected", logging.WARNING,
        username=session.get("user", ""), ip=request.remote_addr, path=request.path,
    )
    return error.description, 400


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


def now_text(delta=timedelta()):
    return (datetime.now() - delta).strftime("%Y-%m-%d %H:%M:%S")


def add_column(conn, table, column, definition):
    """Ajoute une colonne à une base existante (migration sans perte de données)."""
    columns = [row["name"] for row in conn.execute(f"PRAGMA table_info({table})")]
    if column not in columns:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")  # nosemgrep: python.lang.security.audit.formatted-sql-query.formatted-sql-query, python.sqlalchemy.security.sqlalchemy-execute-raw-query.sqlalchemy-execute-raw-query -- noms fixes dans le code, aucune donnée utilisateur


# Messages de démonstration : (expéditeur, destinataire, sujet, corps, ancienneté, lu).
DEMO_MESSAGES = [
    (
        "securite@securemail.local", "aya",
        "Rapport hebdomadaire de sécurité",
        "Bonjour Aya,\n\nLe pipeline DevSecOps s'est exécuté avec succès cette semaine.\n"
        "- Semgrep : aucune vulnérabilité bloquante\n- Gitleaks : aucun secret détecté\n"
        "- Trivy : image conforme à la politique\n- OWASP ZAP : aucune alerte élevée\n\n"
        "Le Security Gate a autorisé le déploiement.\n\nL'équipe Sécurité",
        timedelta(minutes=25), 0,
    ),
    (
        "grafana@securemail.local", "aya",
        "[Résolu] Tentatives de brute force détectées",
        "L'alerte « Brute force » est repassée à l'état normal.\n\n"
        "Le limiteur de connexions a bloqué les tentatives répétées (HTTP 429). "
        "Les événements login_blocked sont consultables dans Loki.",
        timedelta(hours=2), 0,
    ),
    (
        "sami.benali@securemail.local", "aya",
        "Réunion de suivi du projet",
        "Salut Aya,\n\nOn se retrouve jeudi à 10h pour faire le point sur la démonstration "
        "(pipeline, monitoring et tests de charge).\n\nPeux-tu préparer les captures des dashboards ?\n\nSami",
        timedelta(hours=5), 0,
    ),
    (
        "ci@securemail.local", "aya",
        "Pipeline CI : build réussi sur platform-completion",
        "Tous les jobs sont au vert : tests, SAST, secrets, build, Security Gate et DAST.\n"
        "Durée totale : 11 min 42 s.",
        timedelta(days=1, hours=1), 1,
    ),
    (
        "encadrant@securemail.local", "aya",
        "Retour sur le rapport intermédiaire",
        "Bonjour Aya,\n\nBon travail sur l'architecture. Pensez à détailler la politique du "
        "Security Gate et les seuils d'alerte dans la version finale.\n\nCordialement",
        timedelta(days=2, hours=3), 1,
    ),
    (
        "aya", "encadrant@securemail.local",
        "Planning de la soutenance",
        "Bonjour,\n\nVoici le déroulé prévu : présentation de l'architecture, démonstration du "
        "pipeline bloquant une vulnérabilité, puis monitoring en direct.\n\nCordialement,\nAya",
        timedelta(days=1, hours=4), 1,
    ),
    (
        "aya", "sami.benali@securemail.local",
        "Résultats du test de charge k6",
        "Salut Sami,\n\nLe test k6 a envoyé plus de 11 000 requêtes : 0 % d'erreurs et un p95 "
        "de 109 ms. Les graphiques sont dans Grafana.\n\nAya",
        timedelta(days=3), 1,
    ),
]


def seed_demo_data(conn):
    """Ajoute une seule fois des messages réalistes pour la démonstration."""
    done = conn.execute("SELECT value FROM meta WHERE key = 'demo_v2'").fetchone()
    if done is not None:
        return

    for sender, recipient, subject, body, age, is_read in DEMO_MESSAGES:
        conn.execute(
            "INSERT INTO messages (sender, recipient, subject, body, created_at, is_read) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (sender, recipient, subject, body, now_text(age), is_read),
        )

    conn.execute(
        "INSERT INTO drafts (owner, recipient, subject, body, updated_at) VALUES (?, ?, ?, ?, ?)",
        (
            "aya", "equipe@securemail.local", "Checklist avant la démonstration",
            "- Lancer docker compose\n- Vérifier Grafana\n- Préparer la branche de démo",
            now_text(timedelta(hours=1)),
        ),
    )
    conn.execute("INSERT INTO meta (key, value) VALUES ('demo_v2', ?)", (now_text(),))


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

    # Colonnes du webmail : lu / non lu, corbeille (0 = visible, 1 = corbeille, 2 = supprimé).
    add_column(conn, "messages", "is_read", "INTEGER NOT NULL DEFAULT 0")
    add_column(conn, "messages", "recipient_deleted", "INTEGER NOT NULL DEFAULT 0")
    add_column(conn, "messages", "sender_deleted", "INTEGER NOT NULL DEFAULT 0")

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS drafts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            owner TEXT NOT NULL,
            recipient TEXT NOT NULL,
            subject TEXT NOT NULL,
            body TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )
    conn.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")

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
                now_text(timedelta(days=4)),
            ),
        )

    seed_demo_data(conn)

    conn.commit()
    conn.close()


# --- État du système -------------------------------------------------------

PROMETHEUS_URL = os.environ.get("PROMETHEUS_URL", "")
STATUS_CACHE_SECONDS = 15
status_cache = {"time": 0.0, "value": None}
status_lock = threading.Lock()

def public_url(name, default):
    """Lien ouvert par le navigateur : seulement http(s), sinon valeur par défaut."""
    value = os.environ.get(name, default)
    return value if value.startswith(("http://", "https://")) else default


GRAFANA_PUBLIC_URL = public_url("GRAFANA_PUBLIC_URL", "http://localhost:3000")
PROMETHEUS_PUBLIC_URL = public_url("PROMETHEUS_PUBLIC_URL", "http://localhost:9090")
MAILPIT_PUBLIC_URL = public_url("MAILPIT_PUBLIC_URL", "http://localhost:8026")
CADVISOR_PUBLIC_URL = public_url("CADVISOR_PUBLIC_URL", "http://localhost:8080")
PUSHGATEWAY_PUBLIC_URL = public_url("PUSHGATEWAY_PUBLIC_URL", "http://localhost:9091")


def prometheus_targets():
    """Renvoie {job: True/False} d'après la métrique « up », ou None si indisponible."""
    if not PROMETHEUS_URL.startswith(("http://", "https://")):
        return None

    url = PROMETHEUS_URL.rstrip("/") + "/api/v1/query?" + urllib.parse.urlencode({"query": "up"})
    try:
        # URL fixée par l'administrateur (variable d'environnement), jamais par l'utilisateur.
        with urllib.request.urlopen(url, timeout=1.5) as response:  # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
            data = json.load(response)
    except (OSError, ValueError):
        return None

    jobs = {}
    for result in data.get("data", {}).get("result", []):
        job = result["metric"].get("job", "?")
        jobs[job] = jobs.get(job, True) and result["value"][1] == "1"
    return jobs


def system_status():
    """État global : base de données + cibles Prometheus (mis en cache 15 s)."""
    with status_lock:
        if status_cache["value"] and time.monotonic() - status_cache["time"] < STATUS_CACHE_SECONDS:
            return status_cache["value"]

    try:
        conn = get_db()
        conn.execute("SELECT 1").fetchone()
        conn.close()
        database_ok = True
    except sqlite3.Error:
        database_ok = False

    targets = prometheus_targets()
    problems = []
    if not database_ok:
        problems.append("base de données")
    if PROMETHEUS_URL and targets is None:
        problems.append("Prometheus")
    if targets:
        problems += [job for job, up in targets.items() if not up]

    value = {
        "ok": not problems,
        "label": "System Operational" if not problems else "Dégradé",
        "problems": problems,
        "database": database_ok,
        "targets": targets,
    }
    with status_lock:
        status_cache.update(time=time.monotonic(), value=value)
    return value


def security_alerts():
    """Connexions refusées ou bloquées depuis le démarrage (compteur Prometheus)."""
    total = 0
    for result in ("failed", "blocked"):
        total += REGISTRY.get_sample_value(
            "securemail_login_attempts_total", {"result": result}
        ) or 0
    return int(total)


def folder_counts(user):
    conn = get_db()
    counts = conn.execute(
        """
        SELECT
            (SELECT COUNT(*) FROM messages
             WHERE recipient = :u AND recipient_deleted = 0) AS inbox,
            (SELECT COUNT(*) FROM messages
             WHERE recipient = :u AND recipient_deleted = 0 AND is_read = 0) AS unread,
            (SELECT COUNT(*) FROM messages
             WHERE sender = :u AND sender_deleted = 0) AS sent,
            (SELECT COUNT(*) FROM drafts WHERE owner = :u) AS drafts,
            (SELECT COUNT(*) FROM messages
             WHERE (recipient = :u AND recipient_deleted = 1)
                OR (sender = :u AND sender_deleted = 1)) AS trash
        """,
        {"u": user},
    ).fetchone()
    conn.close()
    return dict(counts)


@app.context_processor
def inject_layout():
    # Les compteurs du menu sont chargés par /api/summary (static/layout.js) :
    # le HTML d'une page ne dépend ainsi que de sa propre requête, ce qui évite
    # les faux positifs des scanners DAST qui comparent deux réponses.
    if "user" not in session or request.endpoint == "login":
        return {}
    return {"status": system_status()}


@app.route("/api/summary")
def api_summary():
    if login_required():
        return {"error": "non connecté"}, 401

    status = system_status()
    return {
        "counts": folder_counts(session["user"]),
        "status": {"ok": status["ok"], "label": status["label"]},
        "security_alerts": security_alerts(),
    }


@app.template_filter("short_date")
def short_date(value):
    """« 14:32 » aujourd'hui, « Hier », sinon « 12 déc. »."""
    try:
        date = datetime.strptime(value[:19], "%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError):
        return value
    today = datetime.now().date()
    if date.date() == today:
        return date.strftime("%H:%M")
    if date.date() == today - timedelta(days=1):
        return "Hier"
    months = ["janv.", "févr.", "mars", "avr.", "mai", "juin", "juil.",
              "août", "sept.", "oct.", "nov.", "déc."]
    return f"{date.day} {months[date.month - 1]}"


@app.template_filter("long_date")
def long_date(value):
    try:
        date = datetime.strptime(value[:19], "%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError):
        return value
    return date.strftime("%d/%m/%Y à %H:%M")


def login_required():
    return "user" not in session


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
            error = LOGIN_ERROR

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
        error = LOGIN_ERROR

        return render_template("login.html", error=error), 401

    return render_template("login.html", error=error)


@app.route("/inbox")
def inbox():
    if login_required():
        return redirect(url_for("login"))

    conn = get_db()

    messages = conn.execute(
        """
        SELECT *
        FROM messages
        WHERE recipient = ? AND recipient_deleted = 0
        ORDER BY created_at DESC, id DESC
        """,
        (session["user"],),
    ).fetchall()

    conn.close()

    return render_template(
        "inbox.html",
        messages=messages,
        username=session["user"],
        counts=folder_counts(session["user"]),
        alerts=security_alerts(),
    )


@app.route("/sent")
def sent():
    if login_required():
        return redirect(url_for("login"))

    conn = get_db()
    messages = conn.execute(
        """
        SELECT * FROM messages
        WHERE sender = ? AND sender_deleted = 0
        ORDER BY created_at DESC, id DESC
        """,
        (session["user"],),
    ).fetchall()
    conn.close()

    return render_template(
        "folder.html",
        messages=messages,
        folder="sent",
        title="Messages envoyés",
        empty="Aucun message envoyé.",
    )


@app.route("/trash")
def trash():
    if login_required():
        return redirect(url_for("login"))

    conn = get_db()
    messages = conn.execute(
        """
        SELECT * FROM messages
        WHERE (recipient = :u AND recipient_deleted = 1)
           OR (sender = :u AND sender_deleted = 1)
        ORDER BY created_at DESC, id DESC
        """,
        {"u": session["user"]},
    ).fetchall()
    conn.close()

    return render_template(
        "folder.html",
        messages=messages,
        folder="trash",
        title="Corbeille",
        empty="La corbeille est vide.",
    )


@app.route("/drafts")
def drafts():
    if login_required():
        return redirect(url_for("login"))

    conn = get_db()
    items = conn.execute(
        "SELECT * FROM drafts WHERE owner = ? ORDER BY updated_at DESC, id DESC",
        (session["user"],),
    ).fetchall()
    conn.close()

    return render_template("drafts.html", drafts=items)


@app.route("/drafts/<int:draft_id>/delete", methods=["POST"])
def delete_draft(draft_id):
    if login_required():
        return redirect(url_for("login"))

    conn = get_db()
    deleted = conn.execute(
        "DELETE FROM drafts WHERE id = ? AND owner = ?",
        (draft_id, session["user"]),
    ).rowcount
    conn.commit()
    conn.close()

    if not deleted:
        abort(404)

    log_event("draft_deleted", username=session["user"])
    flash("Brouillon supprimé.")
    return redirect(url_for("drafts"))


@app.errorhandler(OverflowError)
def id_out_of_range(error):
    """Identifiant trop grand pour SQLite (signalé par ZAP) : 404 au lieu d'une erreur 500."""
    return NotFound().get_response()


def log_idor(conn, message_id):
    """Journalise l'accès à un message existant qui appartient à quelqu'un d'autre."""
    exists = conn.execute("SELECT 1 FROM messages WHERE id = ?", (message_id,)).fetchone()
    if exists is not None:
        log_event(
            "idor_blocked", logging.WARNING,
            username=session["user"], ip=request.remote_addr, path=request.path,
        )


def find_message(conn, message_id):
    """Message visible par l'utilisateur, en tant que destinataire ou expéditeur."""
    return conn.execute(
        """
        SELECT * FROM messages
        WHERE id = :id
          AND ((recipient = :u AND recipient_deleted < 2)
            OR (sender = :u AND sender_deleted < 2))
        """,
        {"id": message_id, "u": session["user"]},
    ).fetchone()


@app.route("/message/<int:message_id>")
def message(message_id):
    if login_required():
        return redirect(url_for("login"))

    conn = get_db()
    msg = find_message(conn, message_id)

    if msg is not None and msg["recipient"] == session["user"] and not msg["is_read"]:
        conn.execute("UPDATE messages SET is_read = 1 WHERE id = ?", (message_id,))
        conn.commit()

    conn.close()

    if msg is None:
        conn = get_db()
        log_idor(conn, message_id)
        conn.close()
        abort(404)

    user = session["user"]
    in_trash = (
        (msg["recipient"] == user and msg["recipient_deleted"] == 1)
        or (msg["sender"] == user and msg["sender_deleted"] == 1)
    )

    return render_template(
        "message.html",
        message=msg,
        in_trash=in_trash,
        is_recipient=msg["recipient"] == user,
    )


def set_message_state(message_id, value, allowed):
    """Change l'état « corbeille » d'un message pour l'utilisateur connecté.

    allowed : états de départ acceptés (évite par exemple de restaurer
    un message définitivement supprimé).
    """
    user = session["user"]
    conn = get_db()
    msg = find_message(conn, message_id)

    if msg is None:
        log_idor(conn, message_id)
        conn.close()
        abort(404)

    changed = False
    if msg["recipient"] == user and msg["recipient_deleted"] in allowed:
        conn.execute("UPDATE messages SET recipient_deleted = ? WHERE id = ?", (value, message_id))
        changed = True
    if msg["sender"] == user and msg["sender_deleted"] in allowed:
        conn.execute("UPDATE messages SET sender_deleted = ? WHERE id = ?", (value, message_id))
        changed = True

    conn.commit()
    conn.close()

    if not changed:
        abort(404)


@app.route("/message/<int:message_id>/delete", methods=["POST"])
def delete_message(message_id):
    if login_required():
        return redirect(url_for("login"))

    set_message_state(message_id, 1, allowed=(0,))
    log_event("message_trashed", username=session["user"], message_id=message_id)
    flash("Message déplacé dans la corbeille.")
    return redirect(url_for("inbox"))


@app.route("/message/<int:message_id>/restore", methods=["POST"])
def restore_message(message_id):
    if login_required():
        return redirect(url_for("login"))

    set_message_state(message_id, 0, allowed=(1,))
    log_event("message_restored", username=session["user"], message_id=message_id)
    flash("Message restauré.")
    return redirect(url_for("trash"))


@app.route("/message/<int:message_id>/purge", methods=["POST"])
def purge_message(message_id):
    if login_required():
        return redirect(url_for("login"))

    set_message_state(message_id, 2, allowed=(1,))
    log_event("message_purged", username=session["user"], message_id=message_id)
    flash("Message supprimé définitivement.")
    return redirect(url_for("trash"))


@app.route("/message/<int:message_id>/unread", methods=["POST"])
def mark_unread(message_id):
    if login_required():
        return redirect(url_for("login"))

    conn = get_db()
    changed = conn.execute(
        "UPDATE messages SET is_read = 0 WHERE id = ? AND recipient = ? AND recipient_deleted = 0",
        (message_id, session["user"]),
    ).rowcount
    conn.commit()
    conn.close()

    if not changed:
        abort(404)

    flash("Message marqué comme non lu.")
    return redirect(url_for("inbox"))


@app.route("/compose", methods=["GET", "POST"])
def compose():
    if login_required():
        return redirect(url_for("login"))

    error = None
    user = session["user"]
    draft_id = request.values.get("draft", type=int)
    fields = {
        "recipient": request.args.get("to", ""),
        "subject": request.args.get("subject", ""),
        "body": "",
    }

    if draft_id and request.method == "GET":
        conn = get_db()
        draft = conn.execute(
            "SELECT * FROM drafts WHERE id = ? AND owner = ?",
            (draft_id, user),
        ).fetchone()
        conn.close()
        if draft is None:
            abort(404)
        fields = {key: draft[key] for key in fields}

    if request.method == "POST":
        fields = {key: request.form.get(key, "").strip() for key in fields}
        action = request.form.get("action", "send")
        conn = get_db()

        if action == "draft":
            if not any(fields.values()):
                error = "Le brouillon est vide."
            else:
                values = (fields["recipient"], fields["subject"], fields["body"], now_text())
                updated = 0
                if draft_id:
                    updated = conn.execute(
                        "UPDATE drafts SET recipient = ?, subject = ?, body = ?, updated_at = ? "
                        "WHERE id = ? AND owner = ?",
                        (*values, draft_id, user),
                    ).rowcount
                if not updated:
                    conn.execute(
                        "INSERT INTO drafts (recipient, subject, body, updated_at, owner) "
                        "VALUES (?, ?, ?, ?, ?)",
                        (*values, user),
                    )
                conn.commit()
                conn.close()
                log_event("draft_saved", username=user)
                flash("Brouillon enregistré.")
                return redirect(url_for("drafts"))

        elif not all(fields.values()):
            error = "Tous les champs sont obligatoires."

        else:
            conn.execute(
                """
                INSERT INTO messages
                (sender, recipient, subject, body, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (user, fields["recipient"], fields["subject"], fields["body"], now_text()),
            )
            if draft_id:
                conn.execute("DELETE FROM drafts WHERE id = ? AND owner = ?", (draft_id, user))

            conn.commit()
            conn.close()

            log_event("message_sent", username=user)
            flash("Message envoyé.")
            return redirect(url_for("sent"))

        conn.close()

    return render_template(
        "compose.html",
        error=error,
        fields=fields,
        draft_id=draft_id,
    )


# --- Attaques & tests de sécurité (page Monitoring) -------------------------

# Tests automatisés réels (tests/test_app.py) qui valident chaque protection.
SCENARIO_TESTS = {
    "bruteforce": [
        "test_brute_force_is_blocked", "test_many_usernames_from_one_ip_are_blocked",
        "test_login_works_again_after_the_window", "test_successful_login_resets_failures",
    ],
    "sqli": ["test_login_resists_sql_injection"],
    "xss": ["test_message_content_is_escaped", "test_security_headers_are_present"],
    "csrf": [
        "test_login_without_csrf_token_is_rejected", "test_message_requires_valid_csrf_token",
        "test_login_form_contains_valid_csrf_token", "test_delete_requires_csrf_token",
    ],
    "idor": [
        "test_message_of_another_user_is_hidden", "test_cannot_change_message_of_another_user",
        "test_pages_require_login",
    ],
}

EVENT_LABELS = {
    "login_failed": ("Brute force", "Mot de passe incorrect", "DETECTED"),
    "login_blocked": ("Brute force", "Compte bloqué (HTTP 429)", "BLOCKED"),
    "csrf_rejected": ("CSRF", "Requête sans jeton valide (HTTP 400)", "BLOCKED"),
    "idor_blocked": ("IDOR", "Message d'un autre utilisateur (HTTP 404)", "BLOCKED"),
}

TESTS_IN_CI = "Preuve disponible dans GitHub Actions : job « Tests automatisés »"


def scenario_tests(key):
    """[(nom du test, statut)] d'après reports/pytest.xml, ou None si absent."""
    results = evidence.test_results()
    if results is None:
        return None
    return [
        (name, status)
        for prefix in SCENARIO_TESTS.get(key, [])
        for name, status in sorted(results["tests"].items())
        if name == prefix or name.startswith(prefix + "[")
    ]


def tests_status(key):
    tests = scenario_tests(key)
    if not tests:
        return None
    return "PROTECTED" if all(status == "PASSED" for _, status in tests) else "FAILED"


def events_of(events, *names):
    return [event for event in events or [] if event["event"] in names]


def build_scenarios():
    events = evidence.loki_events()
    reports = evidence.scanner_reports()
    tests = evidence.test_results()
    test_date = tests["date"] if tests else None
    scenarios = []

    def add(key, name, tool, status, date=None, count=None, count_label="", note=""):
        scenarios.append({
            "key": key, "name": name, "tool": tool, "status": status or "INCONNU",
            "date": date, "count": count, "count_label": count_label, "note": note,
        })

    # Brute force : événements réels de Loki (ou compteurs Prometheus si Loki est absent).
    if events is not None:
        failed = events_of(events, "login_failed")
        blocked = events_of(events, "login_blocked")
        found = sorted(failed + blocked, key=lambda e: e["timestamp"], reverse=True)
        status = "BLOCKED" if blocked else ("DETECTED" if failed else tests_status("bruteforce"))
        add("bruteforce", "Brute Force", "Limiteur de connexions + Loki + alerte Grafana",
            status, found[0]["time"] if found else test_date, len(found),
            f"connexions refusées ({len(blocked)} bloquées) sur {evidence.LOKI_WINDOW_HOURS} h",
            "" if found else "Aucune tentative dans Loki : protection validée par tests automatisés")
    else:
        count = security_alerts()
        add("bruteforce", "Brute Force", "Limiteur de connexions + Prometheus",
            "DETECTED" if count else tests_status("bruteforce"), test_date, count,
            "connexions refusées depuis le démarrage", "Loki non configuré")

    # Injection SQL : scénario réel du pipeline (branche demo-sqli-*).
    runs = evidence.sqli_demo_runs()
    demo = next((r for r in runs or [] if r["title"].startswith("DEMO:")), None)
    if demo:
        add("sqli", "SQL Injection", "Semgrep (SAST) + Security Gate",
            "BLOCKED" if demo["conclusion"] == "failure" else demo["conclusion"].upper(),
            demo["time"], None, "",
            f"Faille volontaire sur {demo['branch']} : pipeline {demo['conclusion']}")
    else:
        add("sqli", "SQL Injection", "Semgrep (SAST) + Security Gate", tests_status("sqli"),
            test_date, None, "",
            "Preuve disponible dans GitHub Actions : branche demo-sqli-*, job « Security Gate »")

    # XSS / CSRF / IDOR : tests automatisés, plus les refus réels journalisés.
    for key, name, tool, event in (
        ("xss", "XSS", "Échappement Jinja + Content-Security-Policy", None),
        ("csrf", "CSRF", "Jeton Flask-WTF sur chaque formulaire", "csrf_rejected"),
        ("idor", "IDOR / contrôle d'accès", "Vérification du propriétaire de chaque message", "idor_blocked"),
    ):
        found = events_of(events, event) if event else []
        status = "BLOCKED" if found else tests_status(key)
        note = "Protection validée par tests automatisés" if tests else TESTS_IN_CI
        if found:
            note = "Tentatives réelles refusées (Loki) + " + note.lower()
        add(key, name, tool, status, found[0]["time"] if found else test_date,
            len(found) if found else None, "tentatives refusées" if found else "", note)

    # Scanners du pipeline : rapports réels dans reports/.
    for key, name, tool, scanner in (
        ("gitleaks", "Secret exposure", "Gitleaks", "Gitleaks"),
        ("trivy", "Vulnerable dependencies", "Trivy (image Docker)", "Trivy"),
        ("zap", "DAST", "OWASP ZAP", "ZAP"),
    ):
        report = reports.get(scanner)
        if report is None:
            add(key, name, tool, None, None, None, "",
                f"Preuve disponible dans GitHub Actions : job « {tool} »")
            continue
        findings = report["findings"]
        if key == "trivy":
            count = report["severities"]["HIGH"] + report["severities"]["CRITICAL"]
            label = f"HIGH/CRITICAL ({len(report['blocking'])} avec correctif = bloquantes)"
        elif key == "zap":
            count = len(findings)
            label = f"alertes ({report['severities']['HIGH']} HIGH)"
        else:
            count = len(findings)
            label = "secrets détectés"
        add(key, name, tool, "DETECTED" if report["blocking"] else "PASS",
            report["date"], count, label, f"Rapport {report['file']}")

    return scenarios


def recent_security_events(limit=15):
    """Tableau « Derniers événements de sécurité » : Loki + runs du pipeline."""
    rows = []
    for event in evidence.loki_events() or []:
        kind, detail, result = EVENT_LABELS[event["event"]]
        rows.append({
            "timestamp": event["timestamp"], "time": event["time"], "type": kind,
            "source": event["ip"], "target": event["path"], "detail": detail, "result": result,
        })
    for run in evidence.sqli_demo_runs() or []:
        stamp = datetime.strptime(run["time"], "%d/%m/%Y %H:%M:%S UTC")
        rows.append({
            "timestamp": stamp.replace(tzinfo=timezone.utc).timestamp(),
            "time": run["time"],
            "type": "SQL Injection (pipeline)", "source": f"commit {run['sha']}",
            "target": "app/app.py", "detail": run["title"],
            "result": "BLOCKED" if run["conclusion"] == "failure" else "PASS",
        })
    # Les derniers événements Loki, plus toujours les runs du scénario SQL injection.
    pipeline_rows = [row for row in rows if row["type"].startswith("SQL")]
    loki_rows = [row for row in rows if not row["type"].startswith("SQL")]
    loki_rows.sort(key=lambda row: row["timestamp"], reverse=True)
    rows = loki_rows[: limit - len(pipeline_rows)] + pipeline_rows
    rows.sort(key=lambda row: row["timestamp"], reverse=True)
    return rows


@app.route("/monitoring/proof/<key>")
def proof(key):
    if login_required():
        return redirect(url_for("login"))

    scenario = next((s for s in build_scenarios() if s["key"] == key), None)
    if scenario is None:
        abort(404)

    data = {"tests": scenario_tests(key)}
    if key == "bruteforce":
        events = evidence.loki_events()
        data["events"] = events_of(events, "login_failed", "login_blocked") if events is not None else None
        data["prometheus"] = {
            result: int(REGISTRY.get_sample_value(
                "securemail_login_attempts_total", {"result": result}) or 0)
            for result in ("success", "failed", "blocked")
        }
        mails = evidence.mailpit_alerts()
        data["mails"] = [m for m in mails if "Brute force" in m["subject"]] if mails is not None else None
    elif key == "sqli":
        data["runs"] = evidence.sqli_demo_runs()
        data["semgrep"] = evidence.scanner_reports().get("Semgrep")
    elif key in ("csrf", "idor"):
        events = evidence.loki_events()
        name = "csrf_rejected" if key == "csrf" else "idor_blocked"
        data["events"] = events_of(events, name) if events is not None else None
    elif key in ("gitleaks", "trivy", "zap"):
        tool = {"gitleaks": "Gitleaks", "trivy": "Trivy", "zap": "ZAP"}[key]
        data["report"] = evidence.scanner_reports().get(tool)
        data["ci"] = evidence.latest_ci_run()

    data["gate"] = evidence.scanner_reports().get("gate")
    return render_template(
        "proof.html",
        scenario=scenario,
        data=data,
        actions_url=evidence.GITHUB_ACTIONS_URL,
    )


@app.route("/monitoring")
def monitoring():
    if login_required():
        return redirect(url_for("login"))

    grafana = GRAFANA_PUBLIC_URL.rstrip("/")
    tools = [
        {
            "name": "Application Monitoring",
            "description": "Trafic HTTP, latence p95, erreurs 4xx/5xx, CPU et mémoire du conteneur.",
            "url": f"{grafana}/d/securemail-app-monitoring",
            "job": "securemail",
            "icon": "chart",
        },
        {
            "name": "Logs & Traces",
            "description": "Journaux JSON dans Loki et traces OpenTelemetry dans Tempo, reliés par trace_id.",
            "url": f"{grafana}/d/securemail-logs-traces",
            "job": None,
            "icon": "logs",
        },
        {
            "name": "Security Dashboard",
            "description": "Résultats du Security Gate, scans Semgrep, Gitleaks, Trivy et ZAP, connexions bloquées.",
            "url": f"{grafana}/d/securemail-security",
            "job": "security",
            "icon": "shield",
        },
        {
            "name": "Prometheus",
            "description": "Cibles collectées, requêtes PromQL et état des exporters (SecureMail, cAdvisor).",
            "url": f"{PROMETHEUS_PUBLIC_URL.rstrip('/')}/targets",
            "job": "cadvisor",
            "icon": "target",
        },
        {
            "name": "Mailpit",
            "description": "Boîte de test qui reçoit les e-mails d'alerte envoyés par Grafana.",
            "url": MAILPIT_PUBLIC_URL,
            "job": None,
            "icon": "mail",
        },
    ]

    return render_template(
        "monitoring.html",
        tools=tools,
        alerts=security_alerts(),
        # Cibles Prometheus : nom interne Docker (scrape) et adresse ouvrable depuis le navigateur.
        endpoints=[
            ("securemail", "http://securemail:5000/metrics", "/metrics"),
            ("cadvisor", "http://cadvisor:8080/metrics", f"{CADVISOR_PUBLIC_URL.rstrip('/')}/metrics"),
            ("security", "http://pushgateway:9091/metrics", f"{PUSHGATEWAY_PUBLIC_URL.rstrip('/')}/metrics"),
        ],
        scenarios=build_scenarios(),
        events=recent_security_events(),
        gate=evidence.scanner_reports().get("gate"),
        actions_url=evidence.GITHUB_ACTIONS_URL,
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
