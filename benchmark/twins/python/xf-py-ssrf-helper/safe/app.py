from flask import Flask, request
from pkg.net import fetch

app = Flask(__name__)


@app.route("/fetch")
def fetch_route():
    return fetch("https://example.invalid/status")
