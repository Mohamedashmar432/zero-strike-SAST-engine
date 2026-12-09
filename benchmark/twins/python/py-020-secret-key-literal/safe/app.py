import os

from flask import Flask

app = Flask(__name__)
SECRET_KEY = os.environ["SECRET_KEY"]
app.config["SECRET_KEY"] = SECRET_KEY
