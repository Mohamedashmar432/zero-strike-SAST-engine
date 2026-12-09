from flask import request

from .db import find_user


def show(name):
    return str(find_user(name))


def view():
    return show(request.args["name"])
