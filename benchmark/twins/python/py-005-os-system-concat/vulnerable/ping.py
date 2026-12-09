import os
from flask import request


def ping():
    os.system('ping ' + request.args['h'])  # zs-expect: CWE-78 ZS-PY-005
