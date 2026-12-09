import ast
import sys


def run(expr):
    return ast.literal_eval(expr)


run(sys.argv[1])
