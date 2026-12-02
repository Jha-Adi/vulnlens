"""Small admin panel with backup, user, log and state-restore endpoints."""
import os
import pickle
import sqlite3
import subprocess

from flask import Flask, request

app = Flask(__name__)
BACKUP_DIR = "/srv/backups"
UPLOAD_DIR = "/srv/uploads"


@app.route("/admin/backup")
def backup():
    """Dump one database table to the backup folder."""
    table = request.args.get("table", "users")
    subprocess.call("pg_dump -t " + table + " -f " + BACKUP_DIR + "/dump.sql", shell=True)
    return "ok"


@app.route("/admin/uptime")
def uptime():
    """Report how long the server has been running."""
    return subprocess.check_output("uptime", shell=True).decode()


@app.route("/admin/user")
def user_details():
    """Show one user record, e.g. /admin/user?id=3"""
    uid = request.args.get("id", "")
    conn = sqlite3.connect("admin.db")
    query = "SELECT * FROM users WHERE id = '%s'" % uid
    return {"user": conn.execute(query).fetchone()}


@app.route("/admin/search")
def search():
    """Search users by name."""
    term = request.args.get("q", "")
    conn = sqlite3.connect("admin.db")
    rows = conn.execute("SELECT * FROM users WHERE name LIKE ?", (f"%{term}%",)).fetchall()
    return {"rows": rows}


@app.route("/admin/logs")
def read_log():
    """Show a log file, e.g. /admin/logs?name=app.log"""
    name = request.args.get("name", "app.log")
    with open(os.path.join("/var/log/admin", name)) as fh:
        return fh.read()


@app.route("/admin/delete-upload", methods=["POST"])
def delete_upload():
    """Delete an uploaded file."""
    name = request.form["name"]
    os.remove(os.path.join(UPLOAD_DIR, name))
    return "deleted"


@app.route("/admin/restore", methods=["POST"])
def restore_state():
    """Restore application state from an uploaded snapshot."""
    state = pickle.loads(request.get_data())
    return {"restored": len(state)}
