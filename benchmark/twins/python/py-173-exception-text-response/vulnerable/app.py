from django.http import JsonResponse


def load(request):
    try:
        return JsonResponse({"ok": int(request.GET["n"])})
    except Exception as e:
        return JsonResponse({"error": str(e)}, status=500)  # zs-expect: CWE-209 ZS-PY-173
