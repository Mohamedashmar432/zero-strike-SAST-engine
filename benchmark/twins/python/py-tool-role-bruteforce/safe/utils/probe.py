#!/usr/bin/env python3
import logging
import requests

WORDLIST = ["alpha", "bravo", "charlie"]


def run(password):
    logging.info(password)
    return requests.post("http://lab.invalid/login", data={"p": password})


for candidate in WORDLIST:
    run(candidate)
