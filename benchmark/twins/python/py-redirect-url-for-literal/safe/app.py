from flask import Flask, redirect, request, url_for

app = Flask(__name__)


@app.route("/create", methods=["POST"])
def create():
    filename = request.form.get("title", "untitled")
    return redirect(url_for("view_blog", filename=filename))
