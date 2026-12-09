from flask import Flask, request
from pkg.dao import users

app = Flask(__name__)


@app.route("/u")
def u():
    return str(users.find(request.args["name"]))
