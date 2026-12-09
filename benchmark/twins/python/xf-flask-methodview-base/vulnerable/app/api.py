import os

from app.base import BaseAPI


class PingAPI(BaseAPI):
    def get(self, host):
        os.system("ping -c 1 " + host)  # zs-expect: CWE-78 ZS-PY-005
        return "ok"
