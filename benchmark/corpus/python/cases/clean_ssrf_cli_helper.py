# Operator tool: the URL is a bare helper parameter called only with a literal.
import requests


def fetch(u):
    return requests.get(u).text


if __name__ == "__main__":
    print(fetch("https://example.invalid/status"))
