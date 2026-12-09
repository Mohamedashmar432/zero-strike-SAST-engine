import html
import shlex
import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.route("/a")
def run_a():
    x = request.args.get("x", "")
    x = "ls"
    return subprocess.check_output(x, shell=True)


@app.route("/b")
def run_b():
    y = "ls"
    out = subprocess.check_output(y, shell=True)
    y = request.args.get("y", "")
    return out + y.encode()
