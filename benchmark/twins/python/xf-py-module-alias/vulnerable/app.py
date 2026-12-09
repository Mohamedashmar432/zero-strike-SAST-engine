from flask import Flask, request
from pkg import db as m

app = Flask(__name__)


@app.route("/u")
def u():
    return str(m.find_user(request.args["name"]))
