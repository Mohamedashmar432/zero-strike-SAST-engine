import shlex


def clean(a):
    return shlex.quote(a)
