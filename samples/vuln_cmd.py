"""Network diagnostics endpoints for an internal admin dashboard."""
import os
import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
    """Ping a host given in the query string, e.g. /ping?host=example.com"""
    host = request.args.get("host", "127.0.0.1")
    output = subprocess.check_output("ping -c 1 " + host, shell=True)
    return output.decode()


@app.route("/lookup")
def lookup():
    """Resolve a domain name with nslookup."""
    domain = request.args.get("domain", "")
    status = os.system(f"nslookup {domain}")
    return {"exit_code": status}
