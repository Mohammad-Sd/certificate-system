"""What the Flask apps share: CSRF protection, SQLite, uploads and the key password page."""
import argparse
import hmac
import json
import os
import secrets
import sqlite3
from base64 import b64encode
from functools import wraps
from pathlib import Path

from flask import Flask, abort, current_app, flash, g, redirect, render_template, request, session
from werkzeug.exceptions import HTTPException

from . import keys


def make_app(role, title, data_dir, schema):
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=secrets.token_bytes(32),  # new on each start, so a restart signs everyone out
        SESSION_COOKIE_NAME=f"{role}_session",  # cookies are shared between ports on one host
        SESSION_COOKIE_SAMESITE="Strict",
        MAX_CONTENT_LENGTH=1024 * 1024,
        DATA=Path(data_dir),
    )
    app.config["DATA"].mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(app.config["DATA"] / "app.db") as connection:
        connection.executescript(
            "CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value TEXT NOT NULL);" + schema
        )
    connection.close()

    @app.before_request
    def check_csrf():
        # /api/ is called by the other apps, never by a signed-in browser.
        if request.method == "POST" and not request.path.startswith("/api/"):
            sent = request.form.get("csrf", "")
            if not hmac.compare_digest(sent.encode(), session.get("csrf", "").encode()) or not sent:
                abort(400, "This form has expired. Go back, reload the page and try again.")

    @app.after_request
    def keep_out_of_browser_cache(response):
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.errorhandler(HTTPException)
    def error_page(error):
        if request.path.startswith("/api/"):
            return error
        return render_template("error.html", error=error), error.code

    @app.context_processor
    def template_values():
        if "csrf" not in session:
            session["csrf"] = secrets.token_hex(16)
        # run_demo.py lists all apps here, for the links at the top of each page.
        apps = json.loads(os.environ.get("CERTSYS_APPS", "[]"))
        return {"csrf": session["csrf"], "title": title, "apps": apps}

    @app.teardown_appcontext
    def close_db(_error):
        if "db" in g:
            g.db.close()

    app.jinja_env.filters["fp"] = lambda f: " ".join(f[i:i + 4] for i in range(0, len(f), 4))
    return app


def db():
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATA"] / "app.db", isolation_level=None)
        g.db.row_factory = sqlite3.Row
    return g.db


def get_setting(name, default=None):
    row = db().execute("SELECT value FROM settings WHERE name = ?", (name,)).fetchone()
    return row["value"] if row else default


def set_setting(name, value):
    db().execute("INSERT OR REPLACE INTO settings VALUES (?, ?)", (name, str(value)))


def download_link(value):
    """A link target that holds the whole JSON file, so nothing is stored on the server."""
    text = json.dumps(value, indent=2, ensure_ascii=False)
    return "data:application/json;base64," + b64encode(text.encode()).decode()


def uploaded_json(field):
    """Parse an uploaded JSON object, or raise ValueError."""
    try:
        value = json.loads(request.files[field].read())
    except (KeyError, ValueError, RecursionError):
        value = None
    if not isinstance(value, dict):
        raise ValueError("That is not a valid file.")
    return value


def add_key_gate(app):
    """Add pages to create, unlock and lock this app's private key.

    The key is on disk only in encrypted form. While unlocked it is held in memory,
    and only the browser session that typed the password can use the pages.
    """
    path = app.config["DATA"] / "private.key.json"
    app.extensions["private_key"] = None
    app.extensions["unlock_id"] = None  # changes at each unlock, so older sessions stop working

    @app.post("/unlock")
    def unlock():
        password = request.form["password"]
        try:
            if not path.exists():
                if password != request.form.get("repeat"):
                    raise ValueError("The two passwords are different.")
                keys.save_private_key(keys.generate_private_key(), path, password)
            app.extensions["private_key"] = keys.load_private_key(path, password)
            app.extensions["unlock_id"] = session["unlocked"] = secrets.token_hex(16)
        except (keys.WrongPassword, ValueError) as e:
            flash(str(e))
        return redirect("/")

    @app.post("/lock")
    def lock():
        if session.pop("unlocked", None) == app.extensions["unlock_id"]:
            app.extensions["private_key"] = app.extensions["unlock_id"] = None
        return redirect("/")

    def needs_key(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            if app.extensions["private_key"] is None or session.get("unlocked") != app.extensions["unlock_id"]:
                if request.method == "GET":
                    return render_template("gate.html", exists=path.exists(),
                                           minimum=keys.MIN_PASSWORD_LENGTH)
                abort(403, "Unlock the private key first.")
            return view(*args, **kwargs)
        return wrapper

    return needs_key


def serve(create_app, default_port, **options):
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=default_port)
    parser.add_argument("--data", default="data")
    for name, default in options.items():
        parser.add_argument(f"--{name.replace('_', '-')}", default=default)
    args = vars(parser.parse_args())
    port = args.pop("port")
    create_app(args.pop("data"), **args).run(host="127.0.0.1", port=port)
