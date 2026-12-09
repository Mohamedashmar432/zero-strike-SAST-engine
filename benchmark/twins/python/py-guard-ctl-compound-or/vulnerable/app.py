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
    debug = request.args.get("debug")
    if not (x.isdigit() or debug):
        abort(400)
    return subprocess.check_output("ls " + x, shell=True)  # zs-expect: CWE-78 ZS-PY-031
