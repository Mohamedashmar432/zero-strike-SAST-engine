from flask import request


def build_args():
    return {"name": request.args["name"]}
