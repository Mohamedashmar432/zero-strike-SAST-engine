import os

from django.http import HttpResponse

from app.base import BaseView


class PingView(BaseView):
    def get(self, request, host):
        os.system("ping -c 1 localhost")
        return HttpResponse("ok")
