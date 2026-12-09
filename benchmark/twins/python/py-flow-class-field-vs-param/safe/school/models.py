from typing import NamedTuple


class Course(NamedTuple):
    id: int
    title: str

    @staticmethod
    async def add(conn, title):
        q = "INSERT INTO courses (title) VALUES (%s)"
        async with conn.cursor() as cur:
            await cur.execute(q, (title,))
