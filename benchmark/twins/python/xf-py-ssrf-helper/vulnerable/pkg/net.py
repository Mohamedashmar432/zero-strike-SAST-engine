import requests


def fetch(u):
    return requests.get(u).text  # zs-expect: CWE-918 ZS-PY-025
