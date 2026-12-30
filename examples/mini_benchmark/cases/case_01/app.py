import sqlite3


def lookup(connection, name):
    sql = f"SELECT name FROM users WHERE name = '{name}'"
    return connection.execute(sql).fetchall()


def handle_lookup(connection):
    name = input("User name: ")
    return lookup(connection, name)
