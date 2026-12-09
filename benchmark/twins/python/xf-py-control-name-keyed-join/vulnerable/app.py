import sqlite3

from flask import Flask, request

app = Flask(__name__)
cur = sqlite3.connect("app.db").cursor()


def show(name):
    return "<b>" + name + "</b>"


def lookup(name):
    cur.execute("SELECT * FROM users WHERE name = '" + name + "'")  # zs-expect: CWE-89
    return cur.fetchall()


@app.route("/u")
def u():
    return str(lookup(request.args["name"]))
