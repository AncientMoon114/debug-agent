import flask
from markupsafe import escape


def render_profile():
    display_name = input("Display name: ")
    escaped_name = escape(display_name)
    body = f"<p>{escaped_name}</p>"
    return flask.Response(body, mimetype="text/html")
