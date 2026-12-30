import sqlite3


def lookup(connection, name):
    return connection.execute(
        "SELECT name FROM users WHERE name = ?", (name,)
    ).fetchall()


def handle_lookup(connection):
    name = input("User name: ")
    return lookup(connection, name)
