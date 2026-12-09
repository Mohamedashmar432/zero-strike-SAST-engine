import requests


def fetch(u):
    return requests.post(u).text


if __name__ == "__main__":
    print(fetch("https://example.invalid/status"))
