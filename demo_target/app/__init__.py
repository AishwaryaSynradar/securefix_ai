from pathlib import Path

from flask import Flask

DATA_DIR = Path(__file__).resolve().parent.parent / "data"


def create_app() -> Flask:
    app = Flask(__name__)
    app.config["FILES_DIR"] = str(DATA_DIR / "files")
    app.config["REPORTS_DIR"] = str(DATA_DIR / "reports")

    from app.routes import bp

    app.register_blueprint(bp)
    return app
