import os

from app.base import BaseAPI


class PingAPI(BaseAPI):
    def get(self, host):
        os.system("ping -c 1 localhost")
        return "ok"
