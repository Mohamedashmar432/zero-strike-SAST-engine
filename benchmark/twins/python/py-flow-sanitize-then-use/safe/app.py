import html
import shlex
import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.route("/run")
def run():
    x = request.args.get("x", "")
    x = shlex.quote(x)
    out = subprocess.check_output("ls " + x, shell=True)
    x = request.args.get("y", "")
    return out + x.encode()
