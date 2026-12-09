from flask.views import MethodView


class BaseAPI(MethodView):
    decorators = []
