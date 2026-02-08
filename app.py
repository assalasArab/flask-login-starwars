import re
import time
import sqlite3
from flask import Flask, render_template, request, redirect, url_for, session
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3


app = Flask(__name__)
app.secret_key = "secret"

def init_db():
    conn = sqlite3.connect("users.db")
    conn.execute("drop table if exists users")
    conn.execute("""
        create table if not exists users (
            id integer primary key autoincrement,
            username text unique not null,
            password_hash text not null,
            created_at integer not null
        )
    """)
    conn.commit()
    conn.close()

init_db()
# secret de session a changer en production
app.secret_key = "change_this_secret_key"

# configuration cookies session
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="lax",
    SESSION_COOKIE_SECURE=False
)

db_path = "users.db"

# regex pseudo autorise
username_re = re.compile(r"^[a-z0-9_]{3,30}$")

# protection brute force simple
failed = {}
max_fails = 5
block_seconds = 60


def get_db():
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    conn.execute("""
        create table if not exists users (
            id integer primary key autoincrement,
            username text unique not null,
            password_hash text not null,
            created_at integer not null
        )
    """)
    conn.commit()
    conn.close()


def username_exists(username):
    conn = get_db()
    row = conn.execute(
        "select 1 from users where username = ? limit 1",
        (username,)
    ).fetchone()
    conn.close()
    return row is not None


def client_ip():
    return request.remote_addr or "unknown"


def is_blocked(ip):
    info = failed.get(ip)
    if not info:
        return False
    return time.time() < info.get("until", 0)


def register_fail(ip):
    info = failed.get(ip, {"count": 0, "until": 0})
    info["count"] += 1
    if info["count"] >= max_fails:
        info["until"] = time.time() + block_seconds
        info["count"] = 0
    failed[ip] = info


def clear_fail(ip):
    failed.pop(ip, None)


@app.route("/")
def root():
    return redirect(url_for("login"))


# inscription
@app.route("/register", methods=["get", "post"])
def register():
    if request.method == "get":
        return render_template("register.html", error=None, username="")

    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""

    if not username_re.match(username):
        return render_template(
            "register.html",
            error="pseudo invalide",
            username=username
        ), 400

    if len(password) < 8:
        return render_template(
            "register.html",
            error="mot de passe trop court",
            username=username
        ), 400

    if username_exists(username):
        return render_template(
            "register.html",
            error="pseudo deja utilise",
            username=username
        ), 409

    password_hash = generate_password_hash(password)

    conn = get_db()
    conn.execute(
        "insert into users (username, password_hash, created_at) values (?, ?, ?)",
        (username, password_hash, int(time.time()))
    )
    conn.commit()
    conn.close()

    return redirect(url_for("login"))


# connexion
@app.route("/login", methods=["get", "post"])
def login():
    ip = client_ip()

    if request.method == "get":
        if session.get("user"):
            return redirect(url_for("dashboard"))
        return render_template("login.html", error=None, username="")

    if is_blocked(ip):
        return render_template(
            "login.html",
            error="trop de tentatives",
            username=""
        ), 429

    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""

    conn = get_db()
    row = conn.execute(
        "select id, username, password_hash from users where username = ?",
        (username,)
    ).fetchone()
    conn.close()

    if not row or not check_password_hash(row["password_hash"], password):
        register_fail(ip)
        return render_template(
            "login.html",
            error="identifiants incorrects",
            username=username
        ), 401

    clear_fail(ip)
    session.clear()
    session["user"] = row["username"]
    session["uid"] = row["id"]

    return redirect(url_for("dashboard"))


@app.route("/dashboard")
def dashboard():
    if not session.get("user"):
        return redirect(url_for("login"))
    return render_template("dashboard.html", username=session["user"])


@app.route("/logout", methods=["post"])
def logout():
    session.clear()
    return redirect(url_for("login"))


if __name__ == "__main__":
    init_db()
    app.run(debug=True)
