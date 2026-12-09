from flask import Flask

app = Flask(__name__)
SECRET_KEY = "k3j9x8v7q2w1z5m4n6b8"  # zs-expect: CWE-798 ZS-PY-020
app.config["SECRET_KEY"] = SECRET_KEY
