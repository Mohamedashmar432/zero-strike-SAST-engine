import psycopg2


def connect():
    return psycopg2.connect(host="db.internal", user="svc", password="p4ssw0rd-7731")  # zs-expect: CWE-798 ZS-PY-141
