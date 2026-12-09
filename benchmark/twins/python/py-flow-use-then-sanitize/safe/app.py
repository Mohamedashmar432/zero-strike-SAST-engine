import html
import shlex
import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.route("/run")
def run():
    x = request.args.get("x", "")
    x = shlex.quote(x)
    return subprocess.check_output("echo " + x, shell=True)
