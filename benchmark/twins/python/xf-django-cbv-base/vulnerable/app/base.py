from django.views import View


class BaseView(View):
    template = "page.html"
