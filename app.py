"""
Cybershield AI Detection
- Session-based authentication (signup/login/logout)
- Per-user spam scan records in SQLite
- Rule-based cybersecurity chatbot API
"""
import json
import os
import pickle
import sqlite3
from datetime import datetime
from functools import wraps

from flask import Flask, flash, g, jsonify, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from chatbot import get_chat_reply

BASE_DIR = os.path.dirname(__file__)
DB_PATH = os.path.join(BASE_DIR, "cybershield.db")
STATS_FILE = os.path.join(BASE_DIR, "stats.json")

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-cybershield-secret")

_model = None
_vectorizer = None

FIELD_KEYS = [
    ("email_id", "Email / User ID"),
    ("sender_email", "Sender email"),
    ("subject", "Subject line"),
    ("message", "Message body"),
    ("url", "Link / URL"),
]


def _load_ml():
    global _model, _vectorizer
    if _model is None:
        with open(os.path.join(BASE_DIR, "model.pkl"), "rb") as f:
            _model = pickle.load(f)
        with open(os.path.join(BASE_DIR, "vectorizer.pkl"), "rb") as f:
            _vectorizer = pickle.load(f)


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = sqlite3.connect(DB_PATH)
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS scan_records (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            overall_result TEXT NOT NULL,
            email_id TEXT,
            sender_email TEXT,
            subject TEXT,
            message TEXT,
            url TEXT,
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
        """
    )
    db.commit()
    db.close()


def migrate_legacy_stats():
    """
    Optional one-time migration marker.
    We keep this lightweight: old stats.json isn't merged into user-level stats.
    """
    if not os.path.isfile(STATS_FILE):
        return
    migrated_flag = os.path.join(BASE_DIR, ".stats_migrated")
    if os.path.isfile(migrated_flag):
        return
    with open(migrated_flag, "w", encoding="utf-8") as f:
        f.write("done\n")


def current_user():
    user_id = session.get("user_id")
    if not user_id:
        return None
    row = get_db().execute(
        "SELECT id, name, email, created_at FROM users WHERE id = ?",
        (user_id,),
    ).fetchone()
    return row


def login_required(view_func):
    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            return redirect(url_for("login"))
        return view_func(*args, **kwargs)

    return wrapped


def predict_label(text: str) -> str:
    """Returns 'spam' or 'ham'."""
    _load_ml()
    text = (text or "").strip()
    if not text:
        return "ham"
    vec = _vectorizer.transform([text])
    raw = _model.predict(vec)[0]
    try:
        s = raw.decode("utf-8") if isinstance(raw, bytes) else str(raw)
    except Exception:
        s = str(raw)
    return "spam" if s.strip().lower() == "spam" else "ham"


def user_stats(user_id: int):
    db = get_db()
    total_scans = db.execute(
        "SELECT COUNT(*) AS c FROM scan_records WHERE user_id = ?",
        (user_id,),
    ).fetchone()["c"]
    total_spam = db.execute(
        "SELECT COUNT(*) AS c FROM scan_records WHERE user_id = ? AND overall_result = 'spam'",
        (user_id,),
    ).fetchone()["c"]
    total_safe = total_scans - total_spam
    return {
        "total_scans": total_scans,
        "total_spam": total_spam,
        "total_safe": total_safe,
    }


@app.route("/")
def home():
    if session.get("user_id"):
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/signup", methods=["GET", "POST"])
def signup():
    if session.get("user_id"):
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        name = (request.form.get("name") or "").strip()
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""

        if len(name) < 2 or "@" not in email or len(password) < 6:
            flash("Enter valid name, email, and password (min 6 chars).", "error")
            return render_template("signup.html")

        db = get_db()
        exists = db.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
        if exists:
            flash("Email already registered. Please login.", "error")
            return redirect(url_for("login"))

        db.execute(
            "INSERT INTO users (name, email, password_hash, created_at) VALUES (?, ?, ?, ?)",
            (name, email, generate_password_hash(password), datetime.utcnow().isoformat()),
        )
        db.commit()
        flash("Account created. Please login.", "success")
        return redirect(url_for("login"))

    return render_template("signup.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("user_id"):
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""
        user = get_db().execute(
            "SELECT id, name, email, password_hash FROM users WHERE email = ?",
            (email,),
        ).fetchone()
        if not user or not check_password_hash(user["password_hash"], password):
            flash("Invalid email or password.", "error")
            return render_template("login.html")
        session.clear()
        session["user_id"] = user["id"]
        flash(f"Welcome, {user['name']}!", "success")
        return redirect(url_for("dashboard"))
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("Logged out successfully.", "success")
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    user = current_user()
    db = get_db()
    recent = db.execute(
        """
        SELECT overall_result, subject, sender_email, created_at
        FROM scan_records
        WHERE user_id = ?
        ORDER BY id DESC
        LIMIT 5
        """,
        (user["id"],),
    ).fetchall()
    return render_template(
        "index.html",
        user=user,
        stats=user_stats(user["id"]),
        recent_scans=recent,
    )


@app.route("/api/stats", methods=["GET"])
@login_required
def api_stats():
    return jsonify(user_stats(session["user_id"]))


@app.route("/predict", methods=["POST"])
@login_required
def predict():
    parts = {key: (request.form.get(key) or "").strip() for key, _ in FIELD_KEYS}
    combined_chunks = [v for v in parts.values() if v]
    if not combined_chunks:
        return jsonify({"ok": False, "error": "Enter at least one field."}), 400

    combined_text = " ".join(combined_chunks)
    breakdown = {}
    for key, label in FIELD_KEYS:
        val = parts[key]
        if val:
            breakdown[key] = {
                "label": label,
                "preview": val[:120] + ("..." if len(val) > 120 else ""),
                "result": predict_label(val),
            }

    overall = predict_label(combined_text)

    db = get_db()
    db.execute(
        """
        INSERT INTO scan_records (
            user_id, overall_result, email_id, sender_email, subject, message, url, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            session["user_id"],
            overall,
            parts["email_id"],
            parts["sender_email"],
            parts["subject"],
            parts["message"],
            parts["url"],
            datetime.utcnow().isoformat(),
        ),
    )
    db.commit()

    return jsonify(
        {
            "ok": True,
            "overall": overall,
            "breakdown": breakdown,
            "stats": user_stats(session["user_id"]),
        }
    )


@app.route("/api/chat", methods=["POST"])
@login_required
def api_chat():
    payload = request.get_json(silent=True) or {}
    message = (payload.get("message") or "").strip()
    if not message:
        return jsonify({"ok": False, "error": "Message cannot be empty."}), 400
    response = get_chat_reply(message)
    return jsonify({"ok": True, **response})


with app.app_context():
    init_db()
    migrate_legacy_stats()


if __name__ == "__main__":
    app.run(debug=True)
