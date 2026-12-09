from flask import Flask, request
from pkg.sh import list_dir

app = Flask(__name__)


@app.route("/u")
def u():
    list_dir(request.args["d"])
    return "ok"
