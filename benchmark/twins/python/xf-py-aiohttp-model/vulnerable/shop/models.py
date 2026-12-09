class Item:
    @staticmethod
    async def create(conn, name):
        q = "INSERT INTO items (name) VALUES ('%s')" % name
        async with conn.cursor() as cur:
            await cur.execute(q)  # zs-expect: CWE-89 ZS-PY-186
