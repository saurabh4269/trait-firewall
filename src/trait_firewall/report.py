"""HTML for the scan report and the erasure receipt."""
from __future__ import annotations

from importlib import resources

from jinja2 import Environment, select_autoescape

LOGO = ('<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8">'
        '<path d="M12 2.8 4.5 5.6v6.1c0 4.6 3.1 8.2 7.5 9.5 4.4-1.3 7.5-4.9 7.5-9.5V5.6L12 2.8Z"/>'
        '<path d="M9.5 15.5V8.5h5.2l-1.2 1.75 1.2 1.75H9.5"/></svg>')

_env = Environment(autoescape=select_autoescape(["html"]))


def _tpl(name: str) -> str:
    return resources.files("trait_firewall").joinpath(f"templates/{name}").read_text()


def css() -> str:
    return _tpl("base.css")


def scan_html(data: dict) -> str:
    maxloc = max([b["count"] for b in data.get("by_location", [])] or [1])
    from markupsafe import Markup
    return _env.from_string(_tpl("scan.html")).render(d=data, css=Markup(css()), logo=Markup(LOGO), maxloc=maxloc)


def receipt_html(data: dict) -> str:
    from markupsafe import Markup
    return _env.from_string(_tpl("receipt.html")).render(d=data, css=Markup(css()), logo=Markup(LOGO))


def live_html() -> str:
    return _tpl("live.html").replace("/*CSS*/", css())
