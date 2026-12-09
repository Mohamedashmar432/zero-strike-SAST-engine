import os
import tempfile


def _sanitize_username(username):
    return "".join(ch for ch in username if ch.isalnum() or ch in "-_")


def user_lock(username):
    path = os.path.join(tempfile.gettempdir(), f"lab-{_sanitize_username(username)}.lock")
    with open(path, "w") as fh:
        fh.write("1")
