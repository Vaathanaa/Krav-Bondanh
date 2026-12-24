"""Sign-in, session checks, role restrictions and HTTP security headers."""

import hashlib
import secrets
import time
from functools import wraps

from flask import abort, current_app, flash, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash

from .database import db


def require_https():
    # Waitress sets the scheme from the trusted loopback proxy, never raw request headers.
    if not request.is_secure and not current_app.config.get("LOCAL_HTTP"):
        abort(403, "Open the HTTPS address shown by tailscale serve status.")


def login_required(view):
    """Wrap a route so it requires a signed-in account. Refresh its role and workspace
    from SQLite on each request.
    """
    @wraps(view)
    def wrapper(*a, **kw):
        if "uid" not in session:
            return redirect(url_for("login"))
        row = db().execute(
            "SELECT role, workspace_folder FROM users WHERE id = ?",
            (session["uid"],),
        ).fetchone()
        if not row:
            session.clear()
            return redirect(url_for("login"))
        session["role"] = row["role"]
        session["workspace_folder"] = row["workspace_folder"]
        return view(*a, **kw)

    return wrapper


def personal_drive_required(view):
    """Wrap a personal-drive route so signed-in workspace-only users receive HTTP 403."""
    @wraps(view)
    @login_required
    def wrapper(*a, **kw):
        if session.get("role") == "workspace":
            abort(403)
        return view(*a, **kw)

    return wrapper


def admin_required(view):
    """Wrap an administrative route so only accounts with the current admin role can
    enter.
    """
    @wraps(view)
    @login_required
    def wrapper(*a, **kw):
        if session.get("role") != "admin":
            abort(403)
        return view(*a, **kw)

    return wrapper


def csrf_token() -> str:
    """Create or reuse the session token that forms and upload requests send back to
    Flask.
    """
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


def check_csrf():
    """Compare the token in the form or X-CSRF header with the signed session. Reject a
    missing or incorrect token with HTTP 400.
    """
    sent = request.headers.get("X-CSRF") or request.form.get("csrf", "")
    if not sent or not sent.isascii() or not secrets.compare_digest(sent, session.get("csrf", "")):
        abort(400, "Bad CSRF token")


def security_headers(resp):
    """Add browser instructions to prevent framing and MIME sniffing, suppress referrers
    and disable caching.
    """
    if request.is_secure:
        resp.headers["Strict-Transport-Security"] = "max-age=31536000"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; object-src 'none'; base-uri 'none'; "
        "frame-ancestors 'none'; form-action 'self'"
    )
    if request.endpoint != "static":
        resp.headers["Cache-Control"] = "no-store"
    return resp


def login():
    """Show the login page on GET. On POST, check CSRF and submission limits, verify the
    password hash and start a fresh session on success.
    """
    if request.method == "POST":
        check_csrf()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        now = int(time.time())
        conn = db()
        retry_after = 0
        with conn:
            conn.execute("DELETE FROM login_attempts WHERE expires <= ?", (now,))
            for bucket, limit in [("ip:" + (request.remote_addr or ""), 30),
                                  ("account:" + hashlib.sha256(username.encode()).hexdigest(), 10)]:
                row = conn.execute("SELECT attempts, expires FROM login_attempts WHERE bucket=?",
                                   (bucket,)).fetchone()
                if row and row["attempts"] >= limit:
                    retry_after = row["expires"] - now
                    break
                conn.execute("INSERT INTO login_attempts VALUES (?, ?, 1) ON CONFLICT(bucket) "
                             "DO UPDATE SET attempts=attempts+1", (bucket, now + 300))
        if retry_after:
            return render_template("login.html", login_error="Too many attempts. Please try again later."), 429, {
                "Retry-After": str(retry_after)
            }
        row = conn.execute(
            "SELECT id, username, role, workspace_folder, password_hash FROM users WHERE username = ?",
            (username,),
        ).fetchone()
        stored = row["password_hash"] if row else current_app.config["DUMMY_PASSWORD_HASH"]
        password_ok = check_password_hash(stored, password)
        if row and password_ok:
            # Discard the pre-login session before recording the authenticated user.
            session.clear()
            session["uid"] = row["id"]
            session["username"] = row["username"]
            session["role"] = row["role"]
            session["workspace_folder"] = row["workspace_folder"]
            return redirect(url_for("index"))
        flash("Wrong username or password.")
    return render_template("login.html")


def logout():
    """Validate the sign-out request, clear the session and redirect to the login page."""
    check_csrf()
    session.clear()
    return redirect(url_for("login"))
