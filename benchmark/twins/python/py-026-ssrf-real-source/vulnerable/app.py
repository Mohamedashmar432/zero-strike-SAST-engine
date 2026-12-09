import requests
from flask import Flask, request

app = Flask(__name__)


@app.route("/fetch")
def fetch_route():
    return requests.post(request.args["u"]).text  # zs-expect: CWE-918 ZS-PY-026
