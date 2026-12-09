import html
import shlex
import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.route("/run")
def run():
    x = request.args.get("x", "")
    out = subprocess.check_output("echo " + x, shell=True)  # zs-expect: CWE-78 ZS-PY-031
    x = shlex.quote(x)
    return out + x.encode()
