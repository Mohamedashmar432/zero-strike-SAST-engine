import os

from pkg.clean import clean


def list_dir(d):
    os.system("ls " + clean(d))  # zs-expect: CWE-78
