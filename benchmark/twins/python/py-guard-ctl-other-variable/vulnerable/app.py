import os
import re
import shlex
import subprocess

from flask import Flask, abort, request

app = Flask(__name__)

ALLOWED = {"status", "uptime"}


@app.route("/run")
def run():
    x = request.args.get("x", "")
    y = request.args.get("y", "")
    if not y.isdigit():
        abort(400)
    return subprocess.check_output("ls " + x, shell=True)  # zs-expect: CWE-78 ZS-PY-031
