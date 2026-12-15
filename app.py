import os

from flask import Flask, g, render_template, session
from flask_migrate import Migrate
from flask_wtf.csrf import CSRFProtect

from config import Config
from models import User, db
from routes import register_blueprints

BASE_DIR = os.path.abspath(os.path.dirname(__file__))

migrate = Migrate()
csrf = CSRFProtect()


def create_app(config_class=Config) -> Flask:
    app = Flask(
        __name__,
        template_folder=os.path.join(BASE_DIR, "templates"),
        static_folder=os.path.join(BASE_DIR, "static"),
    )
    app.config.from_object(config_class)

    # Ensure required upload and private storage directories exist (safe on read-only serverless FS)
    for folder_path in (
        os.path.join(app.config["UPLOAD_FOLDER"], "products"),
        os.path.join(app.config["UPLOAD_FOLDER"], "reports"),
        os.path.join(app.config["PRIVATE_STORAGE_FOLDER"], "qr_codes"),
        os.path.join(app.config["PRIVATE_STORAGE_FOLDER"], "certificates"),
    ):
        try:
            os.makedirs(folder_path, exist_ok=True)
        except OSError:
            pass

    db.init_app(app)
    migrate.init_app(app, db)
    csrf.init_app(app)

    @app.before_request
    def load_logged_in_user():
        user_id = session.get("user_id")
        if user_id is None:
            g.user = None
        else:
            user = db.session.get(User, user_id)
            if user and user.is_active:
                g.user = user
            else:
                session.clear()
                g.user = None

    @app.context_processor
    def inject_globals():
        return {
            "current_user": g.get("user", None),
            "app_name": "ProductSure",
        }

    register_blueprints(app)

    @app.errorhandler(403)
    def forbidden(e):
        return render_template("errors/error.html", code=403, title="Access Denied", message="You do not have permission to access this resource."), 403

    @app.errorhandler(404)
    def not_found(e):
        return render_template("errors/error.html", code=404, title="Page Not Found", message="The requested page or record could not be located."), 404

    @app.errorhandler(413)
    def too_large(e):
        return render_template("errors/error.html", code=413, title="File Too Large", message="Uploaded file exceeds the 5 MB maximum limit."), 413

    @app.errorhandler(500)
    def server_error(e):
        return render_template("errors/error.html", code=500, title="Internal Server Error", message="An unexpected error occurred. Please try again."), 500

    return app


app = create_app()


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
