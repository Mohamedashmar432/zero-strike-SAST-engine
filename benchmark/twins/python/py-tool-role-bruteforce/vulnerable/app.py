import logging
from flask import Flask, request

app = Flask(__name__)


@app.route("/login", methods=["POST"])
def login():
    password = request.form["password"]
    logging.info(password)  # zs-expect: CWE-532 ZS-PY-022
    return "ok"
