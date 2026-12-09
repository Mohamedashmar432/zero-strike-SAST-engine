from flask import request


def find(cursor):
    name = request.args.get('name')
    cursor.execute("SELECT * FROM users WHERE name = %s", (name,))
