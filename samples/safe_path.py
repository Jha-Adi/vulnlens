"""Document download endpoint (patched version of vuln_path.py)."""
import os

from flask import Flask, request

app = Flask(__name__)
DOCS_DIR = os.path.realpath("/srv/app/docs")


@app.route("/download")
def download():
    """Return a document, e.g. /download?file=handbook.pdf"""
    filename = request.args.get("file", "readme.txt")
    path = os.path.realpath(os.path.join(DOCS_DIR, filename))
    if not path.startswith(DOCS_DIR + os.sep):
        return {"error": "invalid file name"}, 400
    with open(path, "rb") as fh:
        return fh.read()
