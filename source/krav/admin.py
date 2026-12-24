"""Admin dashboard, account creation and workspace assignments."""

import re
import sqlite3

from flask import abort, current_app, flash, redirect, render_template, request, url_for
from werkzeug.security import generate_password_hash
from werkzeug.utils import secure_filename

from .auth import admin_required, check_csrf
from .database import db
from .files import display_upload_time, shared_folder_names


@admin_required
def admin():
    """Render the admin dashboard with account assignments, shared folders and the latest
    100 upload records.
    """
    users = db().execute(
        "SELECT id, username, role, workspace_folder FROM users ORDER BY username"
    ).fetchall()
    folders = shared_folder_names()
    activity_rows = db().execute(
        "SELECT username, storage_scope, folder_name, filename, uploaded_at "
        "FROM upload_log ORDER BY id DESC LIMIT 100"
    ).fetchall()
    activity = [
        {
            "username": row["username"],
            "location": (
                row["folder_name"]
                if row["storage_scope"] == "shared"
                else "My Drive"
            ),
            "filename": row["filename"],
            "uploaded_at": display_upload_time(row["uploaded_at"]),
        }
        for row in activity_rows
    ]
    return render_template(
        "admin.html", users=users, folders=folders, activity=activity
    )


@admin_required
def create_user():
    """Create a workspace account from the admin form after validating its name, password
    and assigned folder. Store a password hash.
    """
    check_csrf()
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    workspace_folder = request.form.get("workspace_folder", "")
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,32}", username):
        flash("Username must be 1–32 letters, numbers, dots, underscores or hyphens.")
        return redirect(url_for("admin"))
    if len(password) < 10:
        flash("Use a password with at least 10 characters.")
        return redirect(url_for("admin"))
    if workspace_folder not in shared_folder_names():
        flash("Choose an existing shared workspace folder.")
        return redirect(url_for("admin"))
    try:
        db().execute(
            "INSERT INTO users (username, password_hash, role, workspace_folder) "
            "VALUES (?, ?, 'workspace', ?)",
            (username, generate_password_hash(password), workspace_folder),
        )
        db().commit()
    except sqlite3.IntegrityError:
        flash("That username already exists.")
        return redirect(url_for("admin"))
    flash(f"User {username} created.")
    return redirect(url_for("admin"))


@admin_required
def assign_workspace(user_id):
    """Assign an existing non-admin account to a shared workspace. The new assignment
    takes effect on subsequent requests.
    """
    check_csrf()
    folder_name = request.form.get("workspace_folder", "")
    if folder_name not in shared_folder_names():
        flash("Choose an existing shared workspace folder.")
        return redirect(url_for("admin"))
    user = db().execute(
        "SELECT role FROM users WHERE id = ?", (user_id,)
    ).fetchone()
    if not user:
        abort(404)
    if user["role"] == "admin":
        flash("Admin accounts cannot be restricted to a workspace folder.")
        return redirect(url_for("admin"))
    db().execute(
        "UPDATE users SET role = 'workspace', workspace_folder = ? WHERE id = ?",
        (folder_name, user_id),
    )
    db().commit()
    flash(f"Workspace access updated to {folder_name}.")
    return redirect(url_for("admin"))


@admin_required
def create_shared_folder():
    """Create a top-level workspace."""
    check_csrf()
    name = request.form.get("name", "").strip()
    if request.form.get("parent_folder"):
        abort(400, "Shared workspaces only support top-level folders.")
    if not name or len(name) > 50 or secure_filename(name) != name:
        flash("Folder names must be 1–50 characters and use letters, numbers, dots, underscores or hyphens.")
        return redirect(url_for("admin"))
    if current_app.config["SHARED_STORAGE"].is_symlink():
        abort(404)
    target = current_app.config["SHARED_STORAGE"] / name
    try:
        target.mkdir()
    except FileExistsError:
        flash("That shared folder already exists.")
        return redirect(url_for("admin"))
    flash(f"Shared folder {name} created.")
    return redirect(url_for("shared_drive", folder_path=name))
