from markupsafe import Markup


def render_profile():
    display_name = input("Display name: ")
    body = f"<p>{display_name}</p>"
    return Markup(body)
