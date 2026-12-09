import subprocess

from flask import request


class Handler:
    def run(self):
        x = request.args.get("x", "")
        return subprocess.check_output("ls " + x, shell=True)  # zs-expect: CWE-78 ZS-PY-031
