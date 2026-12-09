def run_query(cursor, name):
    cursor.execute("SELECT * FROM users WHERE name = '" + name + "'")
