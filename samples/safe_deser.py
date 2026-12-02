"""Session cookie and configuration import (patched version of vuln_deser.py)."""
import base64
import json

import yaml
from flask import Flask, request

app = Flask(__name__)


@app.route("/profile")
def profile():
    """Show the user stored in the session cookie."""
    cookie = request.cookies.get("session", "")
    session = json.loads(base64.b64decode(cookie))
    return {"user": session.get("user")}


@app.route("/import-config", methods=["POST"])
def import_config():
    """Import a YAML configuration uploaded by the client."""
    config = yaml.safe_load(request.data)
    return {"keys": list(config)}
