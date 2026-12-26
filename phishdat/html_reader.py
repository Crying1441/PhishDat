"""Read an email's HTML as data. Nothing is rendered or loaded.

Splits the text into what a reader would see and what is hidden, and collects
URLs and links.

Limitation: only inline styles and HTML attributes are checked. Text hidden by
a <style> block is reported as visible, so it is still analyzed but not flagged.
"""

import re
from html.parser import HTMLParser
from typing import NamedTuple
from urllib.parse import urljoin, urlsplit

VOID_TAGS = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link",
             "meta", "param", "source", "track", "wbr"}
BLOCK_TAGS = {"p", "div", "br", "tr", "table", "li", "ul", "ol", "h1", "h2", "h3",
              "h4", "h5", "h6", "blockquote", "hr", "form"}
IGNORED_TAGS = {"script", "style", "title"}
MAX_DEPTH = 1000  # deeper nesting is an attempt to slow the parser down
AUTO_CLOSED_TAGS = {"p", "li", "td", "tr"}  # a new one closes the previous one


class Element(NamedTuple):
    """One open tag and the styles its text inherits."""

    tag: str
    hidden: str | None  # why everything inside is hidden
    tiny_font: bool
    color: tuple | None  # None means we could not work it out
    background: tuple | None
    ignored: bool


class HtmlReader(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack = [Element("", None, False, (0, 0, 0), (255, 255, 255), False)]
        self.visible = []  # text pieces
        self.hidden = {}  # method -> text pieces
        self.urls = []  # (url, source)
        self.links = []  # (text, url)
        self.base = ""
        self._link_url = None
        self._link_text = []

    # HTMLParser calls the handle_* methods as it reads the document.

    def handle_starttag(self, tag, attrs):
        attrs = {name: value or "" for name, value in attrs}
        if tag in BLOCK_TAGS:
            self._line_break()
        if tag in AUTO_CLOSED_TAGS and self.stack[-1].tag == tag:
            self.stack.pop()

        if tag == "base":
            self.base = attrs.get("href", "")
        elif tag in ("a", "area"):
            self._finish_link()
            url = self._add_url(attrs.get("href", ""), "link")
            if tag == "a":
                self._link_url = url
        elif tag == "form":
            self._add_url(attrs.get("action", ""), "form")
        elif tag == "img":
            self._add_url(attrs.get("src", ""), "image")

        if tag not in VOID_TAGS:
            self.stack.append(self._style_element(tag, attrs))
            if len(self.stack) > MAX_DEPTH:
                raise ValueError("HTML is nested too deeply")

    def handle_startendtag(self, tag, attrs):
        # Browsers treat <div/> as an opening tag, so we do too.
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag):
        if tag == "a":
            self._finish_link()
        if tag in BLOCK_TAGS:
            self._line_break()
        for i in range(len(self.stack) - 1, 0, -1):
            if self.stack[i].tag == tag:
                del self.stack[i:]
                break

    def handle_data(self, data):
        element = self.stack[-1]
        if element.ignored:
            return
        method = element.hidden
        if not method and element.tiny_font:
            method = "tiny font"
        if not method and _similar(element.color, element.background):
            method = "text color matches background"

        if method:
            self.hidden.setdefault(method, []).append(data)
        else:
            self.visible.append(data)
            if self._link_url:
                self._link_text.append(data)

    def handle_comment(self, data):
        self.hidden.setdefault("html comment", []).append(data + "\n")

    def close(self):
        super().close()
        self._finish_link()

    # Helpers

    def _line_break(self):
        for pieces in (self.visible, *self.hidden.values()):
            pieces.append("\n")

    def _add_url(self, raw, source):
        url = normalize_url(raw, self.base)
        if url:
            self.urls.append((url, source))
        return url

    def _finish_link(self):
        if self._link_url:
            self.links.append(("".join(self._link_text), self._link_url))
        self._link_url = None
        self._link_text = []

    def _style_element(self, tag, attrs):
        parent = self.stack[-1]
        css = parse_style(attrs.get("style", ""))

        color = parent.color
        if "color" in css or "color" in attrs:
            color = parse_color(css.get("color") or attrs.get("color", ""))

        background = parent.background
        value = css.get("background-color") or css.get("background") or attrs.get("bgcolor")
        if value and value not in ("transparent", "none", "inherit"):
            background = parse_color(value)

        tiny = parent.tiny_font
        size = css_number(css.get("font-size"))
        if size is not None:
            tiny = size <= 1 and not css["font-size"].endswith(("em", "%")) or size == 0

        return Element(
            tag=tag,
            hidden=parent.hidden or hiding_method(css, attrs),
            tiny_font=tiny,
            color=color,
            background=background,
            ignored=parent.ignored or tag in IGNORED_TAGS,
        )


def hiding_method(css, attrs):
    """Return how this tag hides its contents, or None."""
    if "hidden" in attrs:
        return "hidden attribute"
    if css.get("display") == "none":
        return "display:none"
    if css.get("visibility") in ("hidden", "collapse"):
        return "visibility:hidden"
    opacity = css_number(css.get("opacity"))
    if opacity is not None and opacity <= 0.05:
        return "transparent text"
    if css.get("overflow") == "hidden":
        if 0 in (css_number(css.get("height")), css_number(css.get("max-height"))):
            return "zero height"
    for name in ("left", "top", "text-indent", "margin-left"):
        offset = css_number(css.get(name))
        if offset is not None and offset <= -500:
            return "positioned off screen"
    return None


def parse_style(style):
    """Turn "color: red; top: 0" into {"color": "red", "top": "0"}."""
    style = re.sub(r"/\*.*?\*/", "", style[:2000].lower())
    css = {}
    for rule in style.split(";"):
        name, _, value = rule.partition(":")
        css[name.strip()] = value.replace("!important", "").strip()
    return css


def css_number(value):
    match = re.match(r"-?(\d+\.?\d*|\.\d+)", value or "")
    return float(match.group()) if match else None


def parse_color(value):
    """Return (red, green, blue), or None if the color isn't understood."""
    value = value.strip().lower()
    if "url(" in value or "gradient" in value:
        return None
    if match := re.search(r"#([0-9a-f]{6}|[0-9a-f]{3})\b", value):
        digits = match.group(1)
        if len(digits) == 3:
            digits = "".join(d * 2 for d in digits)
        return tuple(int(digits[i:i + 2], 16) for i in (0, 2, 4))
    if match := re.search(r"rgba?\(\s*(\d{1,3})\s*,\s*(\d{1,3})\s*,\s*(\d{1,3})", value):
        return tuple(int(n) for n in match.groups())
    return {"white": (255, 255, 255), "black": (0, 0, 0)}.get(value)


def _similar(a, b):
    return bool(a and b) and all(abs(x - y) <= 10 for x, y in zip(a, b))


def normalize_url(raw, base=""):
    """Return an http(s) URL written the way a browser would read it, or None."""
    url = re.sub(r"[\t\r\n]", "", raw).strip().replace("\\", "/")
    try:
        if base:
            url = urljoin(base, url)
        if url.startswith("//"):
            url = "https:" + url
        url = re.sub(r"^(https?):/*", r"\1://", url, flags=re.IGNORECASE)
        parts = urlsplit(url)
        return url if parts.scheme in ("http", "https") and parts.hostname else None
    except ValueError:  # malformed address
        return None
