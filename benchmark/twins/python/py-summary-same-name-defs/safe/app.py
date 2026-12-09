import os
import re
import shlex
import subprocess

from flask import Flask, abort, request

app = Flask(__name__)

ALLOWED = {"status", "uptime"}


def cmd(x):
    return x


def cmd(x):
    return "ls"


@app.route("/run")
def run():
    t = request.args.get("t", "")
    return subprocess.check_output(cmd(t), shell=True)
