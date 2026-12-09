import sqlite3

from flask import Flask, request

app = Flask(__name__)
cur = sqlite3.connect("app.db").cursor()


def show(name):
    return "<b>" + name + "</b>"


def lookup(name):
    cur.execute("SELECT * FROM users WHERE name = '" + name + "'")
    return cur.fetchall()


@app.route("/u")
def u():
    shown = show(request.args["name"])
    return shown + str(lookup("admin"))
