from flask import Flask, request
from pkg.db import find_user

app = Flask(__name__)


@app.route("/u")
def u():
    return str(find_user(request.args["name"]))
