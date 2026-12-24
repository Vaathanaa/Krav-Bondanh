"""HTTP entry points for personal drives, workspaces, sign-in and administration."""

from flask import current_app, redirect, render_template, session, url_for

from . import admin, auth
from .auth import admin_required, check_csrf, login_required, personal_drive_required
from .database import upload_details
from .files import (
    assigned_workspace_folder, authorized_workspace, delete_file, human_size,
    listed_files, shared_folder, shared_folder_names, user_dir,
)
from .transfers import save_uploads, verified_download


def register_routes(app):
    """Keep the endpoint names used by templates and by the upload handlers."""
    app.add_url_rule("/login", view_func=auth.login, methods=["GET", "POST"])
    app.add_url_rule("/logout", view_func=auth.logout, methods=["POST"])

    app.add_url_rule("/", view_func=index)
    app.add_url_rule("/upload", view_func=upload, methods=["POST"])
    app.add_url_rule("/download/<path:name>", view_func=download)
    app.add_url_rule("/delete/<path:name>", view_func=delete, methods=["POST"])

    app.add_url_rule("/admin", view_func=admin.admin)
    app.add_url_rule("/admin/users", view_func=admin.create_user, methods=["POST"])
    app.add_url_rule("/admin/users/<int:user_id>/workspace", view_func=admin.assign_workspace, methods=["POST"])
    app.add_url_rule("/admin/folders", view_func=admin.create_shared_folder, methods=["POST"])

    app.add_url_rule("/shared/<folder_path>", view_func=shared_drive)
    app.add_url_rule("/shared/<folder_path>/upload", view_func=upload_shared, methods=["POST"])
    app.add_url_rule("/shared/<folder_path>/download/<name>", view_func=download_shared)
    app.add_url_rule("/shared/<folder_path>/delete/<name>", view_func=delete_shared, methods=["POST"])


@login_required
def index():
    """Render My Drive with personal files and usage, or redirect a workspace user to
    their assigned shared folder.
    """
    if session.get("role") == "workspace":
        return redirect(
            url_for("shared_drive", folder_path=assigned_workspace_folder())
        )
    details = upload_details("personal", user_id=session["uid"])
    files, used = listed_files(user_dir(), details)
    return render_template(
        "index.html", files=files, used=human_size(used), username=session["username"],
        is_admin=session.get("role") == "admin",
        shared_folders=shared_folder_names() if session.get("role") == "admin" else [],
        upload_limit=current_app.config["MAX_CONTENT_LENGTH"],
    )


@personal_drive_required
def upload():
    """Check CSRF and submit the files to the common upload handler for this user's
    personal drive.
    """
    check_csrf()
    return save_uploads(user_dir(), "personal")


@personal_drive_required
def download(name):
    """Serve a verified file from the signed-in user's personal storage directory."""
    return verified_download(user_dir(), name)


@personal_drive_required
def delete(name):
    check_csrf()
    delete_file(user_dir(), name)
    return redirect(url_for("index"))


@login_required
def shared_drive(folder_path):
    folder = authorized_workspace(folder_path)
    details = upload_details("shared", folder_name=folder_path)
    files, _ = listed_files(folder, details)
    return render_template(
        "shared.html", files=files, folder_path=folder_path,
        username=session["username"], is_admin=session.get("role") == "admin",
        upload_limit=current_app.config["MAX_CONTENT_LENGTH"],
    )


@login_required
def upload_shared(folder_path):
    folder = authorized_workspace(folder_path)
    check_csrf()
    return save_uploads(folder, "shared", folder_path)


@login_required
def download_shared(folder_path, name):
    return verified_download(authorized_workspace(folder_path), name)


@admin_required
def delete_shared(folder_path, name):
    check_csrf()
    delete_file(shared_folder(folder_path), name)
    return redirect(url_for("shared_drive", folder_path=folder_path))
