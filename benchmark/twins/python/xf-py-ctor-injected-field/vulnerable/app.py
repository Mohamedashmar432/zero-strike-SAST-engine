from flask import Flask, request
from pkg.dao import UserDao
from pkg.service import UserService

app = Flask(__name__)


@app.route("/u")
def u():
    svc = UserService(UserDao())
    return str(svc.get(request.args["name"]))
