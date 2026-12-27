"""Small helpers shared by the two files that hold the test emails."""

import html
import textwrap

PASS = ("pass", "pass", "pass")
FAIL = ("fail", "none", "fail")
SPAMMY = ("softfail", "none", "none")


def page(*blocks):
    return "<html><body>\n" + "\n".join(blocks) + "\n</body></html>\n"


def p(text, style=""):
    attribute = f' style="{style}"' if style else ""
    return f"<p{attribute}>{text}</p>"


def link(url, text):
    return f'<a href="{html.escape(url)}">{text}</a>'


def invisible(text):
    """Spell text in Unicode tag characters, which do not show on screen."""
    return "".join(chr(0xE0000 + ord(c)) for c in text)


def plain(text):
    """Tidy an indented text block."""
    return textwrap.dedent(text).strip() + "\n"


def sample(category, technique, sender, subject, text=None, html=None, auth=PASS,
           reply_to=None, files=(), headers=None, envelope=None, gray=False, pair=""):
    """Describe one email. {first} becomes the recipient's first name.

    auth is (SPF, DKIM, DMARC), or None to leave the results header out.
    envelope is the domain that really sent it, when it isn't the From domain.
    gray marks a legitimate email where "suspicious" is also a fair verdict.
    pair names two emails that are the same except for one thing.
    """
    return dict(category=category, technique=technique, sender=sender, subject=subject,
                text=text, html=html, auth=auth, reply_to=reply_to, files=files,
                headers=headers or {}, envelope=envelope, gray=gray, pair=pair)
