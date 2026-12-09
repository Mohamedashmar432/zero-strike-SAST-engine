__all__ = ["find_user"]

import sqlite3

cur = sqlite3.connect("app.db").cursor()


def find_user(name):
    cur.execute("SELECT * FROM users WHERE name = '" + name + "'")
    return cur.fetchall()
