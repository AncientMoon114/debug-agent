"""A tiny teaching fixture, not part of the 60-repository benchmark."""


def find_user(connection, username):
    sql = f"SELECT name FROM users WHERE name = '{username}'"
    return connection.execute(sql).fetchall()


def handle_user_lookup(connection):
    # input() is the untrusted source for this minimal command-line fixture.
    username = input("Username: ")
    return find_user(connection, username)
