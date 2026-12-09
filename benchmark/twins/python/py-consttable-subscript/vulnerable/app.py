import os
import re
import shlex
import subprocess

from flask import Flask, abort, request

app = Flask(__name__)

ALLOWED = {"status", "uptime"}


CMDS = {"status": "uptime", "disk": "df -h"}


@app.route("/run")
def run():
    k = request.args.get("k", "")
    return subprocess.check_output(k, shell=True)  # zs-expect: CWE-78 ZS-PY-031
