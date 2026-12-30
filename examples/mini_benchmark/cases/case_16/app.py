import sqlite3


def lookup(connection, name):
    sql = f"SELECT name FROM users WHERE name = ?"
    return connection.execute(sql, (name,)).fetchall()


def handle_lookup(connection):
    name = input("User name: ")
    return lookup(connection, name)
