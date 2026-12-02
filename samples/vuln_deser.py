"""Session cookie and configuration import endpoints."""
import base64
import pickle

import yaml
from flask import Flask, request

app = Flask(__name__)


@app.route("/profile")
def profile():
    """Show the user stored in the session cookie."""
    cookie = request.cookies.get("session", "")
    session = pickle.loads(base64.b64decode(cookie))
    return {"user": session.get("user")}


@app.route("/import-config", methods=["POST"])
def import_config():
    """Import a YAML configuration uploaded by the client."""
    config = yaml.load(request.data, Loader=yaml.Loader)
    return {"keys": list(config)}
