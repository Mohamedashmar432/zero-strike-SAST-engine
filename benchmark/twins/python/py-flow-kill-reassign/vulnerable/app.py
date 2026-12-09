import html
import shlex
import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.route("/a")
def run_a():
    x = "ls"
    x = request.args.get("x", "")
    return subprocess.check_output(x, shell=True)  # zs-expect: CWE-78 ZS-PY-031
