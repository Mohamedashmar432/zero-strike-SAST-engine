from flask import Flask

from pkg.ctx import build_args
from pkg.db import find_user

app = Flask(__name__)


@app.route("/u")
def u():
    args = build_args()
    return str(find_user(args["name"]))
