import os

from django.http import HttpResponse

from app.base import BaseView


class PingView(BaseView):
    def get(self, request, host):
        os.system("ping -c 1 " + host)  # zs-expect: CWE-78 ZS-PY-005
        return HttpResponse("ok")
