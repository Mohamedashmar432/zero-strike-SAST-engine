# ZS-PY-186: DB-API execute() with a query built from a real request source
from flask import request


def find_user(cursor):
    name = request.args.get('name')
    cursor.execute("SELECT * FROM users WHERE name = '" + name + "'")
