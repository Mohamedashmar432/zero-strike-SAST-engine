from flask import Flask, request
from pkg.paths import data_file

app = Flask(__name__)


@app.route("/u")
def u():
    with open(data_file()) as fh:  # zs-expect: CWE-22
        return fh.read()
