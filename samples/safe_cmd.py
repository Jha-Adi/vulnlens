"""Network diagnostics endpoint (patched version of vuln_cmd.py)."""
import re
import subprocess

from flask import Flask, request

app = Flask(__name__)
HOST_RE = re.compile(r"[A-Za-z0-9.-]{1,253}")


@app.route("/ping")
def ping():
    """Ping a host given in the query string, e.g. /ping?host=example.com"""
    host = request.args.get("host", "127.0.0.1")
    if not HOST_RE.fullmatch(host):
        return {"error": "invalid host"}, 400
    result = subprocess.run(["ping", "-c", "1", host], capture_output=True, text=True, check=False)
    return result.stdout
