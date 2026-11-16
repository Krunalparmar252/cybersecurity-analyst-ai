import sqlite3


def login(username, password, conn):
    query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
    conn.cursor().execute(query)

