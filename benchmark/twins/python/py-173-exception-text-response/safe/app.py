import logging

from django.http import JsonResponse

log = logging.getLogger(__name__)


def load(request):
    try:
        return JsonResponse({"ok": int(request.GET["n"])})
    except Exception:
        log.exception("load failed")
        return JsonResponse({"error": "internal error"}, status=500)
