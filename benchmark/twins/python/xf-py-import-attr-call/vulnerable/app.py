from flask import Flask, request
import pkg.db

app = Flask(__name__)


@app.route("/u")
def u():
    return str(pkg.db.find_user(request.args["name"]))
