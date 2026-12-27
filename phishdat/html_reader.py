"""Read an email's HTML as data. Nothing is rendered or loaded.

Python's own HTML reader disagrees with browsers about broken HTML. A sender can
use that to show a person a message that the tool never sees. So this reader
follows the rules that browsers follow: https://html.spec.whatwg.org/#parsing

It splits the text into what a reader would see and what is hidden, and collects
the links. When unsure it keeps the text as hidden, so nothing is lost silently.

Limitation: styles are only partly understood. Text hidden by @media rules or
unusual selectors is reported as visible.
"""

import re
import unicodedata
from collections import Counter, defaultdict
from html import unescape
from html.entities import html5
from typing import NamedTuple
from urllib.parse import unquote, urljoin, urlsplit

from .letters import INVISIBLE

VOID_TAGS = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link",
             "meta", "param", "source", "track", "wbr"}
BLOCK_TAGS = {"p", "div", "br", "tr", "table", "li", "ul", "ol", "h1", "h2", "h3",
              "h4", "h5", "h6", "blockquote", "hr", "form"}
AUTO_CLOSED_TAGS = {"p", "li", "td", "tr"}  # a new one closes the previous one
CODE_TAGS = {"script", "style", "title"}  # never shown as text
FALLBACK_TAGS = {"iframe", "noembed", "noframes"}  # shown only by very old programs
SHOWN_RAW_TAGS = {"xmp", "textarea", "plaintext"}
RAW_TAGS = CODE_TAGS | FALLBACK_TAGS | SHOWN_RAW_TAGS  # tags inside them don't count
MAX_DEPTH = 1000  # deeper nesting is an attempt to slow the reader down

# What we tell the analyst and the LLM about tricks. Fixed texts, never from the email.
TWO_ADDRESSES = "A link has two different addresses, so mail apps may disagree about where it goes"
IN_CODE = "Text or links sit inside code that isn't normally shown, which can hide them from scanners"
DISGUISED = "A link's address is written in a disguised way"
NOT_A_WEB_PAGE = "A link opens a file share, a program or built-in data instead of a web page"

SPACE = " \t\n\r\f"  # what HTML counts as a space
COMMENT_END = re.compile(r"--!?>")
TAG_START = re.compile(rf"</?([a-z][^{SPACE}/>]*)", re.IGNORECASE)
BETWEEN_ATTRIBUTES = re.compile(rf"[{SPACE}/]*")
ATTRIBUTE_NAME = re.compile(rf"[^{SPACE}/>][^{SPACE}/>=]*")
EQUALS = re.compile(rf"[{SPACE}]*=[{SPACE}]*")
UNQUOTED = re.compile(rf"[^{SPACE}>]*")
ORDINARY_MARKUP = re.compile(r"<(!doctype|!\[(end)?if|\?xml)", re.IGNORECASE)


def read_tag(html, pos):
    """Read attributes up to the closing ">".

    Return (attributes, position after it, whether it ends in "/>"), or None if it never closes.
    """
    attributes = []
    while True:
        gap = BETWEEN_ATTRIBUTES.match(html, pos)
        pos = gap.end()
        if pos == len(html):
            return None
        if html[pos] == ">":
            return attributes, pos + 1, gap.group().endswith("/")
        name = ATTRIBUTE_NAME.match(html, pos)
        pos, value = name.end(), ""
        if equals := EQUALS.match(html, pos):
            pos = equals.end()
            if html[pos:pos + 1] in ('"', "'"):
                end = html.find(html[pos], pos + 1)
                if end < 0:
                    return None
                value, pos = html[pos + 1:end], end + 1
            else:
                unquoted = UNQUOTED.match(html, pos)
                value, pos = unquoted.group(), unquoted.end()
        attributes.append((name.group().lower(), _unescape_attribute(value)))


def _unescape_attribute(value):
    """Decode &amp; and the like, but not the "&copy=" in a link such as ?a=1&copy=2."""
    def decode(match):
        name, after = match.group(1), value[match.end():match.end() + 1]
        plain = name[0] != "#" and name[-1] != ";"
        return match.group() if plain and (after == "=" or name not in html5) else unescape(match.group())
    return re.sub(r"&(#?\w+;?)", decode, value)


class Look(NamedTuple):
    """What a style does to text. None means it doesn't say. () is a color we don't understand."""

    hidden: str | None = None  # how it hides text
    tiny: bool | None = None
    color: tuple | None = None
    background: tuple | None = None


class Element(NamedTuple):
    """One open tag, with the look its text inherits."""

    tag: str
    look: Look


class HtmlReader:
    def __init__(self, sheet=None):
        self.stack = [Element("", Look(None, False, (0, 0, 0), (255, 255, 255)))]
        self.open_tags = Counter()
        self.sheet = sheet or {}  # selector -> Look, from <style> blocks
        self.styles = []  # the text of <style> blocks
        self.visible = []  # text pieces
        self.hidden = {}  # method -> text pieces
        self.urls = []  # (url, source)
        self.links = []  # (text, url)
        self.tricks = []
        self.base = ""
        self._link = None  # (tag, url) of the link being read
        self._link_text = []

    def feed(self, html):
        """Split the HTML into tags, comments and text, the way a browser does."""
        pos = 0
        while pos < len(html):
            start = html.find("<", pos)
            if start != pos:
                end = start if start >= 0 else len(html)
                self._text(unescape(html[pos:end]))
                pos = end
            elif html.startswith("<!--", pos):
                # <!--> is a whole comment, but <!--!> only starts one.
                end = COMMENT_END.search(html, pos + (4 if html.startswith("!>", pos + 4) else 2))
                self._comment(html[pos + 4:end.start() if end else len(html)])
                pos = end.end() if end else len(html)
            elif html.startswith("<![CDATA[", pos) and self._in_drawing():
                end = html.find("]]>", pos)
                end = end if end >= 0 else len(html)
                self._text(html[pos + 9:end])
                self._check_code(html[pos + 9:end])
                pos = end + 3
            elif tag := TAG_START.match(html, pos):
                pos = self._tag(html, pos, tag)
            elif html[pos + 1:pos + 2] in ("!", "?", "/"):  # browsers skip to the next ">"
                end = html.find(">", pos)
                end = end if end >= 0 else len(html)
                if not ORDINARY_MARKUP.match(html, pos):
                    self._hide("html comment", html[pos + 2:end] + "\n")
                pos = end + 1
            else:
                self._text("<")
                pos += 1
        self._finish_link()

    def _tag(self, html, pos, match):
        """Handle one tag, and any text inside it that must not be read as tags."""
        found = read_tag(html, match.end())
        if not found:  # the tag never closes, so browsers drop the rest
            self._hide("unfinished html tag", html[pos:])
            return len(html)
        attributes, pos, self_closing = found
        tag = match.group(1).lower()
        if match.group().startswith("</"):
            self._close(tag)
            return pos
        self._open(tag, attributes, self_closing)
        if tag not in RAW_TAGS or self._in_drawing():  # in a drawing, these are ordinary tags
            return pos
        end = re.compile(rf"</{tag}(?=[{SPACE}/>])", re.IGNORECASE).search(html, pos)
        self._raw(tag, html[pos:end.start() if end else len(html)], closed=bool(end))
        return end.start() if end else len(html)

    def _comment(self, text):
        """Old Outlook versions show the inside of <!--[if mso]> comments, so read those as HTML."""
        outlook = re.match(r"\s*\[if [^\]]*\]>", text, re.IGNORECASE)
        if not outlook:
            self._hide("html comment", text + "\n")
            return
        inside = HtmlReader(self.sheet)
        inside.feed(text[outlook.end():].removesuffix("<![endif]"))
        self._hide("text only Outlook shows", "".join(inside.visible) + "\n")
        for method, pieces in inside.hidden.items():
            self.hidden.setdefault(method, []).extend(pieces)
        self.urls += inside.urls
        self.links += inside.links
        for trick in inside.tricks:
            self._trick(trick)

    def _check_code(self, text, closed=True):
        """Text that we skip must end, and not contain tags. Otherwise another mail app may show it."""
        if re.search(r"</?[a-z]", text, re.IGNORECASE) or (text.strip() and not closed):
            self._hide("inside html code", unescape(text) + "\n")
            self._trick(IN_CODE)
            return True
        return False

    def _raw(self, tag, text, closed):
        if tag in SHOWN_RAW_TAGS:
            self._text(unescape(text) if tag == "textarea" else text)
            self._check_code(text)
            return
        if tag == "style":
            self.styles.append(text)
            added = re.findall(r"""content\s*:\s*["']([^"']{3,})""", text, re.IGNORECASE)
            if words := [part for part in added if re.search(r"[^\W\d_]{3}", part)]:
                self._hide("text added by a style", "\n".join(words))
        if not self._check_code(text, closed) and tag in FALLBACK_TAGS:
            self._hide("fallback text", unescape(text) + "\n")

    def _in_drawing(self):
        return bool(self.open_tags["svg"] or self.open_tags["math"])

    # Tags

    def _open(self, tag, attributes, self_closing):
        attrs = {}
        for name, value in attributes:
            if name == "style" and name in attrs:
                attrs[name] += ";" + value
            attrs.setdefault(name, value)  # like browsers, use the first of two
        if tag in BLOCK_TAGS:
            self._line_break()
            if self.stack[-1].tag == "p":
                self._pop()
        if tag in AUTO_CLOSED_TAGS and self.stack[-1].tag == tag:
            self._pop()

        self._collect_links(tag, attrs, attributes)
        if tag not in VOID_TAGS and not (self_closing and tag in ("svg", "math")):
            self.stack.append(Element(tag, self._look(tag, attrs)))
            self.open_tags[tag] += 1
            if len(self.stack) > MAX_DEPTH:
                raise ValueError("HTML is nested too deeply")

    def _close(self, tag):
        if self._link and tag == self._link[0]:
            self._finish_link()
        if tag in BLOCK_TAGS:
            self._line_break()
        if self.open_tags[tag]:
            while self._pop() != tag:
                pass

    def _pop(self):
        tag = self.stack.pop().tag
        self.open_tags[tag] -= 1
        return tag

    def _text(self, text):
        look = self.stack[-1].look
        method = look.hidden or ("tiny font" if look.tiny else None)
        if not method and _similar(look.color, look.background):
            method = "text color matches background"
        if method:
            self._hide(method, text)
        else:
            self.visible.append(text)
            if self._link:
                self._link_text.append(text)

    def _hide(self, method, text):
        self.hidden.setdefault(method, []).append(text)

    def _trick(self, text):
        if text not in self.tricks:
            self.tricks.append(text)

    def _line_break(self):
        for pieces in (self.visible, *self.hidden.values()):
            pieces.append("\n")

    # Links

    def _collect_links(self, tag, attrs, attributes):
        if tag == "base":
            address = attrs.get("href", "")
            if self.base and address not in ("", self.base):
                self._trick(TWO_ADDRESSES)
            self.base = self.base or address
            return
        if tag == "a":
            self._finish_link()
        for name in ("href", "xlink:href"):
            if name in attrs and tag != "link":
                addresses = [value for other, value in attributes if other == name]
                self._finish_link()
                self._link = (tag, self._add_url(attrs[name], "link"))
                if len(set(addresses)) > 1:
                    self._trick(TWO_ADDRESSES)
                    for address in addresses[1:]:
                        self._add_url(address, "second address")
                if tag in VOID_TAGS:
                    self._finish_link()
        if tag == "meta" and attrs.get("http-equiv", "").strip().lower() == "refresh":
            target = re.match(r"[^;,]*[;,]\s*(?:url\s*=\s*)?[\"']?([^\"']*)", attrs.get("content", ""), re.IGNORECASE)
            self._add_url(target.group(1) if target else "", "redirect")
        shown = "frame" if tag in ("iframe", "frame", "embed") else "image"
        for name, source in (("action", "form"), ("formaction", "form"), ("data", "frame"),
                             ("src", shown), ("background", "image")):
            if name in attrs:
                self._add_url(attrs[name], source)

    def _add_url(self, raw, source):
        """Remember a web address. Anything else is returned as it is, so it can still be shown."""
        url = normalize_url(raw, self.base)
        if url:
            self.urls.append((url, source))
        if source not in ("image", "frame"):
            if is_disguised(raw):
                self._trick(DISGUISED)
            if re.match(r"\s*(?:\\\\|(?:file|search|search-ms|data|ms-[a-z-]+):)", raw, re.IGNORECASE):
                self._trick(NOT_A_WEB_PAGE)
        return url or " ".join(raw.split())

    def _finish_link(self):
        if self._link and self._link[1] and not self._link[1].startswith("#"):
            self.links.append(("".join(self._link_text), self._link[1]))
        self._link = None
        self._link_text = []

    # Styles

    def _look(self, tag, attrs):
        """Combine the inherited look with <style> rules, attributes and the tag's own style."""
        names = ["*", tag, *("." + name for name in attrs.get("class", "").lower().split()),
                 "#" + attrs.get("id", "").lower()]
        looks = [self.sheet[name] for name in names if name in self.sheet]
        looks.append(Look("hidden attribute" if "hidden" in attrs else "not shown by mail apps"
                          if tag in ("template", "datalist") else None, None,
                          parse_color(attrs["color"]) or () if "color" in attrs else None,
                          parse_color(attrs["bgcolor"]) or () if "bgcolor" in attrs else None))
        if "style" in attrs:
            looks.append(read_style(attrs["style"]))
        look = self.stack[-1].look
        for new in looks:
            look = Look(look.hidden or new.hidden,
                        look.tiny if new.tiny is None else new.tiny,
                        look.color if new.color is None else new.color,
                        look.background if new.background is None else new.background)
        return look


def read_html(html):
    """Read the HTML. Styles can come after the text they hide, so <style> blocks are read first."""
    reader = HtmlReader()
    reader.feed(html)
    if reader.styles:
        reader = HtmlReader(read_sheet("\n".join(reader.styles)))
        reader.feed(html)
    return reader


# Styles

def read_sheet(css):
    """Read simple rules such as .note {display: none}. Return {selector: Look}.

    Only the last name in a selector is used. Rules inside @media are skipped,
    because honest emails use them to hide parts on phones.
    """
    rules, selector, depth = defaultdict(list), "", 0
    for piece in re.split(r"([{}])", _without_comments(css)):
        if piece == "{":
            depth += 1
        elif piece == "}":
            depth = max(0, depth - 1)
        elif depth == 0:
            selector = piece.rpartition(";")[2].lower()
        elif depth == 1 and "@" not in selector:
            for part in selector.split(","):
                name = re.split(r"[\s>+~]", part.strip())[-1]
                name = name[max(name.rfind("."), name.rfind("#"), 0):]
                if re.fullmatch(r"[.#]?[\w-]+|\*", name):
                    rules[name].append(piece)
    return {name: read_style(";".join(styles)) for name, styles in rules.items()}


def read_style(style):
    """Work out what a style such as "color: red; font-size: 0" does to text.

    If any part of it hides the text, the text counts as hidden. Otherwise a
    sender could add a second, invalid value that only confuses us.
    """
    hidden = tiny = color = background = None
    css = [(name.strip(), value.replace("!important", "").strip()[:100]) for name, _, value in
           (rule.partition(":") for rule in _without_comments(style).lower().split(";"))]
    clipped = any(name.startswith("overflow") and value == "hidden" for name, value in css)
    for name, value in css:
        hidden = hidden or _hiding_method(name, value, clipped)
        if name == "font-size" and (size := css_number(value)) is not None:
            relative = value.endswith(("em", "%"))
            small = size <= (0.1 if value.endswith("em") else 10 if relative else 1)
            if small or not relative:  # "1em" inside tiny text is still tiny
                tiny = tiny or small
        elif name == "color":
            color = parse_color(value) or color or ()
            if value == "transparent" or _see_through(value):
                hidden = hidden or "transparent text"
        elif name in ("background", "background-color") and value not in ("transparent", "none", "inherit"):
            background = parse_color(value) or background or ()
    return Look(hidden, tiny, color, background)


def _hiding_method(name, value, clipped):
    number = css_number(value)
    if name == "display" and value == "none":
        return "display:none"
    if name == "visibility" and value in ("hidden", "collapse"):
        return "visibility:hidden"
    if name == "opacity" and number is not None and number <= (5 if "%" in value else 0.05):
        return "transparent text"
    if name in ("height", "max-height", "width", "max-width") and clipped and number is not None and number <= 1:
        return "zero size"
    if name in ("left", "top", "text-indent", "margin-left") and number is not None and number <= -500:
        return "positioned off screen"
    if name == "transform" and re.search(r"scale[xy]?\(\s*0*(\.0\d*)?\s*[,)]", value):
        return "zero size"
    if (name == "clip-path" and value != "none") or (name == "clip" and re.match(r"rect\(\s*[01]\D", value)):
        return "clipped away"
    return None


def _without_comments(css):
    """Remove comments, and decode escapes such as \\64 isplay for display."""
    css = re.sub(r"/\*.*?(?:\*/|\Z)", "", css, flags=re.DOTALL)
    return re.sub(r"\\([0-9a-f]{1,6})\s?", lambda m: chr(min(int(m.group(1), 16), 0x10FFFF)), css,
                  flags=re.IGNORECASE)


def css_number(value):
    match = re.match(r"-?(\d+\.?\d*|\.\d+)", value)
    return float(match.group()) if match else None


NEAR_WHITE = {"white", "snow", "ivory", "ghostwhite", "whitesmoke", "floralwhite", "mintcream", "azure"}


def parse_color(value):
    """Return (red, green, blue), or None if the color isn't understood."""
    value = value.strip().lower()[:100]
    if "url(" in value or "gradient" in value:
        return None
    if match := re.search(r"#([0-9a-f]{3,8})\b", value):
        digits = match.group(1)
        if len(digits) < 6:
            digits = "".join(d * 2 for d in digits)
        return tuple(int(digits[i:i + 2], 16) for i in (0, 2, 4))
    if match := re.search(r"rgba?\(\s*(\d{1,3})[\s,]+(\d{1,3})[\s,]+(\d{1,3})", value):
        return tuple(int(n) for n in match.groups())
    return (255, 255, 255) if value in NEAR_WHITE else (0, 0, 0) if value == "black" else None


def _see_through(value):
    """True for a color with almost no opacity, such as rgba(0,0,0,0) or #0000."""
    match = re.search(r"rgba?\([^)]*[,/]\s*([\d.]+)\s*\)", value) if value.count(",") == 3 or "/" in value else None
    if match:
        return (css_number(match.group(1)) or 0) <= 0.05
    return bool(re.fullmatch(r"#(?:[0-9a-f]{3}0|[0-9a-f]{6}0[0-9a-f])", value))


def _similar(a, b):
    return bool(a and b) and all(abs(x - y) <= 30 for x, y in zip(a, b))


# Addresses

def normalize_url(raw, base=""):
    """Return an http(s) URL written the way a browser would read it, or None."""
    url = re.sub(r"[\t\r\n]", "", raw).strip("".join(map(chr, range(33)))).replace("\\", "/")
    if url[:4].lower() == "www.":  # mail apps turn these into links
        url = "http://" + url
    try:
        if base:
            url = urljoin(base, url)
        if url.startswith("//"):
            url = "https:" + url
        url = re.sub(r"^(https?):/*", r"\1://", url, flags=re.IGNORECASE)
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            return None
        user, at, address = parts.netloc.rpartition("@")
        if address.startswith("["):  # an IPv6 address
            return url
        host, colon, port = address.partition(":")
        clean = clean_host(host)
        if clean != host.lower():  # leave ordinary addresses exactly as written
            scheme, _, rest = url.partition("://")
            url = f"{scheme}://{user}{at}{clean}{colon}{port}{rest[len(parts.netloc):]}"
        return url
    except ValueError:  # malformed address
        return None


def clean_host(host):
    """Undo ways to disguise a host: tallowm%65re.example, soft hyphens, 3325256711."""
    clean = unicodedata.normalize("NFKC", INVISIBLE.sub("", unquote(host))).lower()
    clean = clean.replace("\u3002", ".").rstrip(".")
    if not clean or re.search(r"[\s/?#@:\\]", clean):
        return host  # not a valid host, so leave it as written
    return _ip_from_number(clean) or clean


def is_disguised(raw):
    """True if the host is written in a way that only makes sense as a disguise."""
    match = re.match(r"\s*(?:https?:)?[/\\]{2,}(?:[^/?#\\]*@)?([^/?#\\:]*)", raw, re.IGNORECASE)
    host = unicodedata.normalize("NFC", match.group(1)).lower().rstrip(".") if match else ""
    return bool(host) and clean_host(host) != host


def _ip_from_number(host):
    """Browsers read 3325256711, 0xC6336407 and 0306.063.100.7 all as 198.51.100.7."""
    parts = host.split(".")
    if len(parts) > 4 or not all(re.fullmatch(r"0x[0-9a-f]*|\d+", part) for part in parts):
        return None
    try:
        numbers = [int(p[2:] or "0", 16) if p[:2] == "0x" else int(p, 8 if p[0] == "0" else 10) for p in parts]
        *first, last = numbers
        whole = last.to_bytes(4 - len(first), "big")
        return ".".join(str(n) for n in (*bytes(first), *whole))
    except (ValueError, OverflowError):
        return None
