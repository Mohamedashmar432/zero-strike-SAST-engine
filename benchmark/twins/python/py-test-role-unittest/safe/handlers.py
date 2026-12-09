import subprocess
import unittest

from flask import request


class HandlerTest(unittest.TestCase):
    def test_run(self):
        x = request.args.get("x", "")
        return subprocess.check_output("ls " + x, shell=True)
