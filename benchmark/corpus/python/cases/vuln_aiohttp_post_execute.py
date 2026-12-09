# ZS-PY-186: aiohttp handler, request.post() value formatted into a query
from aiohttp import web


async def add_item(request):
    data = await request.post()
    cur = request.app["db"].cursor()
    cur.execute("INSERT INTO items (name) VALUES ('%s')" % data["name"])
    return web.Response(text="ok")
