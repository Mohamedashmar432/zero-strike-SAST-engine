class Item:
    @staticmethod
    async def create(conn, name):
        q = "INSERT INTO items (name) VALUES (%s)"
        async with conn.cursor() as cur:
            await cur.execute(q, (name,))
