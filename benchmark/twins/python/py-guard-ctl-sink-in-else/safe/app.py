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
    if x.isdigit():
        return subprocess.check_output("ls " + x, shell=True)
    else:
        return "not numeric"
