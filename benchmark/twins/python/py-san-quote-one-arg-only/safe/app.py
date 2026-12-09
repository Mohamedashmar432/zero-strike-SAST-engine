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
    x = shlex.quote(x)
    return subprocess.check_output("echo %s %s" % (a, x), shell=True)
