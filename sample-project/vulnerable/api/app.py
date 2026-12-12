# Python (Flask) vibe-coded API: rules 2, 3, 4, 5, 6, 7, 8
import os
import pickle
import sqlite3
import jwt
from flask import Flask, request, render_template_string
from flask_cors import CORS

app = Flask(__name__)
CORS(app)


@app.route("/login", methods=["POST"])
def login():
    db = sqlite3.connect("app.db")
    email = request.form["email"]
    row = db.execute(f"SELECT * FROM users WHERE email = '{email}'").fetchone()
    return {"ok": bool(row)}


@app.route("/admin/users")
def admin_users():
    return {"users": []}


@app.route("/hello")
def hello():
    return render_template_string("<h1>Hello " + request.args.get("name", "") + "</h1>")


@app.route("/ping", methods=["POST"])
def ping():
    os.system("ping -c 1 " + request.form["host"])
    return "ok"


@app.route("/import", methods=["POST"])
def import_data():
    data = pickle.loads(request.data)
    return {"n": len(data)}


def user_from(token):
    return jwt.decode(token, options={"verify_signature": False})


if __name__ == "__main__":
    app.run(debug=True)
