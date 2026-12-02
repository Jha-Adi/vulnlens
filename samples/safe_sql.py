"""User and order lookup service (patched version of vuln_sql.py)."""
import sqlite3

from flask import Flask, request

app = Flask(__name__)
DB_PATH = "users.db"


def get_db():
    return sqlite3.connect(DB_PATH)


@app.route("/user")
def find_user():
    """Look up a user by name, e.g. /user?name=alice"""
    username = request.args.get("name", "")
    cursor = get_db().cursor()
    cursor.execute("SELECT id, name, email FROM users WHERE name = ?", (username,))
    return {"rows": cursor.fetchall()}


@app.route("/orders")
def list_orders():
    """List the orders of one user, e.g. /orders?user_id=7"""
    user_id = int(request.args.get("user_id", "0"))
    rows = get_db().execute("SELECT * FROM orders WHERE user_id = ?", (user_id,)).fetchall()
    return {"orders": rows}
