from flask import Flask, request
from pkg.dao import make_dao

app = Flask(__name__)


@app.route("/u")
def u():
    dao = make_dao()
    return str(dao.find(request.args["name"]))
