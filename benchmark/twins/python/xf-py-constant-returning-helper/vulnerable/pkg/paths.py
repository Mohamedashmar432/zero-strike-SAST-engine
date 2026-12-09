from flask import request


def data_file():
    return request.args["f"]
