import os
import tempfile


def read_report(user_path):
    with open(user_path, "r") as fh:  # zs-expect: CWE-22 ZS-PY-008
        return fh.read()


def user_lock(username):
    path = os.path.join(tempfile.gettempdir(), f"lab-{username}.lock")
    with open(path, "w") as fh:  # zs-expect: CWE-22 ZS-PY-008
        fh.write("1")
