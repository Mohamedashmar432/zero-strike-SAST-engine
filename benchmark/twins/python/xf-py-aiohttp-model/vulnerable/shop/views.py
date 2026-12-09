from aiohttp import web

from shop.models import Item


async def create_item(request):
    data = await request.post()
    conn = request.app["db"]
    await Item.create(conn, data["name"])
    return web.Response(text="ok")


def setup(app):
    app.router.add_post("/items", create_item)
