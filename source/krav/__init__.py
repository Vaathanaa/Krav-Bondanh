"""Build the Flask application and register its HTTP and database hooks."""

from threading import BoundedSemaphore

from flask import Flask, request

from . import auth, database, routes
from .config import BASE, configure_app
from .transfers import request_too_large


def create_app():
    # Keep templates, static assets and default private data under source/.
    app = Flask(__name__, root_path=str(BASE))
    configure_app(app)
    app.extensions["download_slots"] = BoundedSemaphore(2)
    app.teardown_appcontext(database.close_db)
    app.before_request(auth.require_https)

    @app.before_request
    def limit_form_size():
        if request.method == "POST" and request.endpoint not in {"upload", "upload_shared"}:
            request.max_content_length = min(app.config["MAX_CONTENT_LENGTH"], 32 * 1024)

    app.before_request(database.ensure_database)
    app.after_request(auth.security_headers)
    app.register_error_handler(413, request_too_large)
    app.jinja_env.globals["csrf_token"] = auth.csrf_token
    routes.register_routes(app)
    return app
