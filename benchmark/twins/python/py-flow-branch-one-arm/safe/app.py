import html
import shlex
import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.route("/run")
def run():
    name = request.args.get("n", "")
    x = "ls"
    if request.args.get("q"):
        x = shlex.quote(name)
    out = subprocess.check_output("echo " + x, shell=True)
    x = request.args.get("y", "")
    return out + x.encode()
