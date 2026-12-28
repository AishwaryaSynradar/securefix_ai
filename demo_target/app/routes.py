import os
import subprocess

import yaml
from flask import Blueprint, abort, current_app, g, request

from app import db
from app.utils import is_safe_report_name

bp = Blueprint("main", __name__)


def get_db():
    if "db" not in g:
        g.db = db.get_connection()
    return g.db


@bp.route("/user")
def user():
    name = request.args.get("name", "")
    found = db.find_user(get_db(), name)
    if found is None:
        abort(404)
    return found


@bp.route("/ping")
def ping():
    host = request.args.get("host", "localhost")
    result = subprocess.run(f"ping -c 1 {host}", shell=True, capture_output=True, text=True)
    return {"output": result.stdout}


@bp.route("/download")
def download():
    filename = request.args.get("file", "")
    path = os.path.join(current_app.config["FILES_DIR"], filename)
    with open(path, encoding="utf-8") as fh:
        return fh.read()


@bp.route("/hello")
def hello():
    name = request.args.get("name", "guest")
    return f"<h1>Hello {name}</h1>"


@bp.route("/prefs", methods=["POST"])
def prefs():
    data = yaml.load(request.get_data(as_text=True), Loader=yaml.Loader)
    return {"prefs": data}


@bp.route("/report")
def report():
    name = request.args.get("name", "daily.txt")
    if not is_safe_report_name(name):
        abort(400)
    path = os.path.join(current_app.config["REPORTS_DIR"], name)
    with open(path, encoding="utf-8") as fh:
        return fh.read()
