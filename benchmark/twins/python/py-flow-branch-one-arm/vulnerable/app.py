import html
import shlex
import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.route("/run")
def run():
    x = request.args.get("x", "")
    if request.args.get("q"):
        x = shlex.quote(x)
    return subprocess.check_output("echo " + x, shell=True)  # zs-expect: CWE-78 ZS-PY-031
