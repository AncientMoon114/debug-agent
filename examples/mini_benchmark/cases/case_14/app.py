from markupsafe import Markup, escape


def render_profile():
    display_name = input("Display name: ")
    escaped_name = escape(display_name)
    body = f"<p>{escaped_name}</p>"
    return Markup(body)
