"""SecureLogin: a small login system with hashing, lockout and security alerts."""
import os
import re
import secrets
import sqlite3
from datetime import datetime, timedelta
from functools import wraps

from flask import (Flask, abort, flash, g, redirect, render_template,
                   request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

MAX_ATTEMPTS = 5
LOCK_MINUTES = 15

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
    DATABASE=os.path.join(os.path.dirname(os.path.abspath(__file__)), "users.db"),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
)
# Used so that unknown usernames take as long to reject as wrong passwords.
DUMMY_HASH = generate_password_hash("not-a-real-password")


def db():
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_):
    conn = g.pop("db", None)
    if conn:
        conn.close()


def init_db():
    with sqlite3.connect(app.config["DATABASE"]) as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            failed_attempts INTEGER NOT NULL DEFAULT 0,
            locked_until TEXT,
            created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS events(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            event TEXT NOT NULL,
            ip TEXT,
            created_at TEXT NOT NULL);
        """)


def now():
    return datetime.now().replace(microsecond=0)


def log_event(username, event):
    db().execute("INSERT INTO events(username,event,ip,created_at) VALUES(?,?,?,?)",
                 (username, event, request.remote_addr, now().isoformat(" ")))
    db().commit()


def password_problems(password):
    rules = [
        (len(password) >= 8, "at least 8 characters"),
        (re.search(r"[A-Z]", password), "an uppercase letter"),
        (re.search(r"[a-z]", password), "a lowercase letter"),
        (re.search(r"\d", password), "a number"),
        (re.search(r"[^A-Za-z0-9]", password), "a symbol"),
    ]
    return [message for ok, message in rules if not ok]


@app.before_request
def csrf_protect():
    if request.method == "POST":
        token = session.get("csrf")
        sent = request.form.get("csrf", "")
        if not token or not secrets.compare_digest(token.encode(), sent.encode()):
            abort(400)


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user" not in session:
            flash("Please log in first.", "error")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


@app.route("/")
def home():
    return render_template("home.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")
        problems = password_problems(password)
        if not re.fullmatch(r"[a-z0-9_]{3,20}", username):
            flash("Username: 3-20 letters, numbers or underscores.", "error")
        elif problems:
            flash("Password needs " + ", ".join(problems) + ".", "error")
        elif password != request.form.get("confirm", ""):
            flash("Passwords do not match.", "error")
        else:
            try:
                db().execute(
                    "INSERT INTO users(username,password_hash,created_at) VALUES(?,?,?)",
                    (username, generate_password_hash(password), now().isoformat(" ")))
                log_event(username, "Account created")
                flash("Account created. Please log in.", "ok")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("That username is taken.", "error")
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")
        user = db().execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if user is None:
            check_password_hash(DUMMY_HASH, password)
            flash("Invalid username or password.", "error")
            return render_template("login.html")

        locked = user["locked_until"] and datetime.fromisoformat(user["locked_until"])
        if locked and locked > now():
            log_event(username, "Blocked: account is locked")
            flash(f"Account locked. Try again after {locked:%H:%M}.", "error")
        elif check_password_hash(user["password_hash"], password):
            db().execute("UPDATE users SET failed_attempts=0, locked_until=NULL WHERE id=?",
                         (user["id"],))
            log_event(username, "Successful login")
            session.clear()
            session.permanent = True
            session["user"] = username
            return redirect(url_for("dashboard"))
        else:
            # An expired lock starts a fresh count.
            attempts = 1 if locked else user["failed_attempts"] + 1
            until = None
            if attempts >= MAX_ATTEMPTS:
                until = (now() + timedelta(minutes=LOCK_MINUTES)).isoformat(" ")
            db().execute("UPDATE users SET failed_attempts=?, locked_until=? WHERE id=?",
                         (attempts, until, user["id"]))
            log_event(username, "ALERT: account locked" if until else "Failed login")
            if until:
                flash(f"Too many failed attempts. Locked for {LOCK_MINUTES} minutes.", "error")
            else:
                flash("Invalid username or password.", "error")
    return render_template("login.html")


@app.route("/dashboard")
@login_required
def dashboard():
    events = db().execute("SELECT * FROM events WHERE username=? ORDER BY id DESC LIMIT 15",
                          (session["user"],)).fetchall()
    last_ok = db().execute(
        "SELECT id FROM events WHERE username=? AND event='Successful login' "
        "ORDER BY id DESC LIMIT 1 OFFSET 1", (session["user"],)).fetchone()
    failed = db().execute(
        "SELECT COUNT(*) FROM events WHERE username=? AND id>? "
        "AND event!='Successful login' AND event!='Account created'",
        (session["user"], last_ok["id"] if last_ok else 0)).fetchone()[0]
    return render_template("dashboard.html", events=events, failed=failed)


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("Logged out.", "ok")
    return redirect(url_for("login"))


init_db()

if __name__ == "__main__":
    app.run(debug=False)
