from flask import request


def find(cursor):
    name = request.args.get('name')
    cursor.execute("SELECT * FROM users WHERE name = '" + name + "'")  # zs-expect: CWE-89 ZS-PY-186
