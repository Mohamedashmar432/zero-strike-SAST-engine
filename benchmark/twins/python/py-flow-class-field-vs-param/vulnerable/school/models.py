from typing import NamedTuple


class Course(NamedTuple):
    id: int
    title: str

    @staticmethod
    async def add(conn, title):
        q = "INSERT INTO courses (title) VALUES ('%s')" % title
        async with conn.cursor() as cur:
            await cur.execute(q)  # zs-expect: CWE-89 ZS-PY-186
