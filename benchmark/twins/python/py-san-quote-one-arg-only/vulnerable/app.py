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
    a = shlex.quote(request.args.get("a", ""))
    return subprocess.check_output("echo %s %s" % (a, x), shell=True)  # zs-expect: CWE-78 ZS-PY-031
