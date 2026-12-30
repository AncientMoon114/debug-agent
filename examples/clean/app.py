"""Parameter binding contrast for the teaching fixture."""


def find_user(connection, username):
    return connection.execute(
        "SELECT name FROM users WHERE name = ?", (username,)
    ).fetchall()


def handle_user_lookup(connection):
    username = input("Username: ")
    return find_user(connection, username)
