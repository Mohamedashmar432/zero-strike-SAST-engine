from flask import Flask, redirect, request, url_for

app = Flask(__name__)


@app.route("/create", methods=["POST"])
def create():
    target = request.args.get("next", "/")
    return redirect(target)  # zs-expect: CWE-601 ZS-PY-028


@app.route("/other", methods=["POST"])
def other():
    endpoint = request.args.get("to", "index")
    return redirect(url_for(endpoint) + request.args.get("tail", ""))  # zs-expect: CWE-601 ZS-PY-028
