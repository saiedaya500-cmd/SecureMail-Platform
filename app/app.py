import os
import sqlite3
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
from werkzeug.security import generate_password_hash, check_password_hash
from prometheus_flask_exporter import PrometheusMetrics


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE = os.path.join(BASE_DIR, "securemail.db")

app = Flask(__name__)

# Pour le développement uniquement.
# Plus tard, cette valeur sera fournie par une variable d'environnement.
app.secret_key = os.environ.get("SECRET_KEY", "dev-only-change-me")

# Expose automatiquement /metrics pour Prometheus.
metrics = PrometheusMetrics(app)

metrics.info(
    "securemail_info",
    "Informations sur l'application SecureMail",
    version="1.0.0",
)


def get_db():
    conn = sqlite3.connect(DATABASE)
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

        conn = get_db()

        user = conn.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,),
        ).fetchone()

        conn.close()

        if user and check_password_hash(user["password"], password):
            session["user"] = username
            return redirect(url_for("inbox"))

        error = "Nom d'utilisateur ou mot de passe incorrect."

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

    app.run(
        host="0.0.0.0",
        port=5000,
        debug=False,
    )