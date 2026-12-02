"""Document and avatar download endpoints."""
import os

from flask import Flask, request

app = Flask(__name__)
DOCS_DIR = "/srv/app/docs"


@app.route("/download")
def download():
    """Return a document, e.g. /download?file=handbook.pdf"""
    filename = request.args.get("file", "readme.txt")
    path = os.path.join(DOCS_DIR, filename)
    with open(path, "rb") as fh:
        return fh.read()


@app.route("/avatar")
def avatar():
    """Return the avatar image of a user, e.g. /avatar?user=alice"""
    user = request.args.get("user", "default")
    with open(f"static/avatars/{user}.png", "rb") as fh:
        return fh.read()
