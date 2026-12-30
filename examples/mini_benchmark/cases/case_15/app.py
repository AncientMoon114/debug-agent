import sqlite3


def search_users(connection):
    name = input("User name: ")
    return connection.execute(
        f"SELECT name FROM users WHERE name = '{name}'"
    ).fetchall()
