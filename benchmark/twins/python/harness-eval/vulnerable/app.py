import sys


def run(expr):
    return eval(expr)  # zs-expect: CWE-95 ZS-PY-001


run(sys.argv[1])
