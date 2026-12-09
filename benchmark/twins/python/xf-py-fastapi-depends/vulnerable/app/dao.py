import sqlite3

cur = sqlite3.connect("app.db").cursor()


class UserDao:
    def find(self, name):
        cur.execute("SELECT * FROM users WHERE name = '" + name + "'")  # zs-expect: CWE-89
        return cur.fetchall()


def get_dao() -> UserDao:
    return UserDao()
