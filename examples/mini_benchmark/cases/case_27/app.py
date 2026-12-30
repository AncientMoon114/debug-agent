import flask


def render_profile():
    display_name = input("Display name: ")
    body = f"<p>{display_name}</p>"
    return flask.Response(body, mimetype="text/html")
