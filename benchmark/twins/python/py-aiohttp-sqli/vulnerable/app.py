from aiohttp import web


async def add_item(request):
    data = await request.post()
    conn = request.app["db"]
    cur = conn.cursor()
    cur.execute("INSERT INTO items (name) VALUES ('%s')" % data["name"])  # zs-expect: CWE-89 ZS-PY-186
    return web.Response(text="ok")


def make_app():
    app = web.Application()
    app.router.add_post("/items", add_item)
    return app
