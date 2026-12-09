from aiohttp import web

from school.models import Course


async def add_course(request):
    data = await request.post()
    conn = request.app["db"]
    await Course.add(conn, data["title"])
    return web.Response(text="ok")


def setup(app):
    app.router.add_post("/courses", add_course)
