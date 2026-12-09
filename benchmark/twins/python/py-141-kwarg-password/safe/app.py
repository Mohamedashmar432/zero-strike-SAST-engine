import os

import psycopg2


def connect():
    return psycopg2.connect(host="db.internal", user="svc", password=os.getenv("DB_PASSWORD"))
