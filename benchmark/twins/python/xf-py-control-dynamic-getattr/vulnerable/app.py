from flask import Flask, request
from pkg import handlers

app = Flask(__name__)


@app.route("/u")
def u():
    op = request.args["op"]
    return str(getattr(handlers, op)(request.args["name"]))
