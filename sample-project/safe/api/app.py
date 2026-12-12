# Python (Flask) API written safely
import os
import json
import sqlite3
import subprocess
import jwt
from flask import Flask, request, render_template, abort
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_login import login_required, current_user

app = Flask(__name__)
CORS(app, origins=[os.environ["FRONTEND_URL"]])
limiter = Limiter(get_remote_address, app=app)


@app.route("/login", methods=["POST"])
@limiter.limit("5 per minute")
def login():
    db = sqlite3.connect("app.db")
    email = request.form["email"]
    row = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    return {"ok": bool(row)}


@app.route("/admin/users")
@login_required
def admin_users():
    if not current_user.is_admin:
        abort(403)
    return {"users": []}


@app.route("/hello")
def hello():
    return render_template("hello.html", name=request.args.get("name", ""))


@app.route("/ping", methods=["POST"])
@login_required
def ping():
    subprocess.run(["ping", "-c", "1", request.form["host"]], check=False)
    return "ok"


@app.route("/import", methods=["POST"])
@login_required
def import_data():
    data = json.loads(request.data)
    return {"n": len(data)}


def user_from(token):
    return jwt.decode(token, os.environ["JWT_SECRET"], algorithms=["HS256"])


if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")
