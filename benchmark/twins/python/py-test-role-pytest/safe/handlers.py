import subprocess

import pytest
from flask import request


@pytest.fixture
def user_input():
    return request.args.get("x", "")


def test_handler(user_input):
    x = user_input
    return subprocess.check_output("ls " + x, shell=True)
