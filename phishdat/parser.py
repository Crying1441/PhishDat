"""Turn a raw .eml into a ParsedEmail.

URLs are only read as text, never opened. Attachments are hashed in memory and
never written to disk, unpacked or run. The one exception is an attached email,
which is also read as text, because that is how people report phishing.
"""

import base64
import hashlib
import ipaddress
import quopri
import re
from email import message_from_bytes
from email.policy import EmailPolicy
from email.utils import collapse_rfc2231_value, parseaddr
from pathlib import Path
from urllib.parse import unquote, urlsplit

from .html_reader import DISGUISED, is_disguised, normalize_url, read_html
from .letters import INVISIBLE
from .models import (Attachment, AuthResults, Header, HiddenText, Link,
                     ParsedEmail, Url)

MAX_BYTES = 25 * 1024 * 1024
MAX_TEXT = 2_000_000  # characters of message text. Real emails are far smaller
MAX_PARTS = 500  # text, files and attached emails in one file
# Longest header, in characters. Python is very slow at reading long addresses and types.
MAX_HEADER = {"content-type": 5_000, "content-disposition": 5_000, "content-transfer-encoding": 5_000}
MAX_HEADER |= dict.fromkeys(["from", "to", "cc", "bcc", "reply-to", "sender"], 25_000)
MAX_OTHER_HEADER = 100_000
MAX_ALL_HEADERS = 300_000
MAX_ATTACHED_EMAILS = 5  # in one file, counting emails inside attached emails
MAX_LEVELS = 3  # an email in an email in an email

URL_IN_TEXT = re.compile(r"(?:https?://|\bwww\.)[^\s<>\"']+", re.IGNORECASE)
DOMAIN_IN_TEXT = re.compile(r"(?:[a-z0-9-]+\.)+[a-z]{2,}", re.IGNORECASE)
FILE_EXTENSIONS = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt",
                   "csv", "html", "htm", "png", "jpg", "zip"}

# Unicode "tag" characters: an invisible copy of ASCII, used to smuggle text.
TAG_CHARS = re.compile("[\U000e0000-\U000e007f]+")


class MailPolicy(EmailPolicy):
    """Python's normal rules, except that raw UTF-8 headers are read as mail apps read them.

    Python turns each such character into "?", which would hide a name like T\u0251llowmere.
    """

    def header_fetch_parse(self, name, value):
        if len(value) > MAX_HEADER.get(name.lower().removeprefix("resent-"), MAX_OTHER_HEADER):
            raise EmailParseError("one of its headers is too long")
        if not hasattr(value, "name"):  # not parsed yet
            value = value.encode("utf-8", "surrogateescape").decode("utf-8", "replace")
        return super().header_fetch_parse(name, value)


MAIL_POLICY = MailPolicy()


class EmailParseError(Exception):
    """The file could not be read as an email. It needs manual review."""


def parse_file(path):
    return parse_bytes(Path(path).read_bytes())


def parse_bytes(raw):
    """Parse one email. Emails attached to it are only hashed."""
    return _parse(raw)[1]


def parse_report(raw):
    """Parse an email and the emails attached to it, such as one a user reported.

    Return (email, attached emails, problems). A problem means that something
    attached could not be judged, so the whole file must not be called benign.
    """
    msg, email = _parse(raw)
    attached, problems = [], []
    waiting = [(msg, 1)]
    while waiting:
        msg, level = waiting.pop(0)
        for part in _leaf_parts(msg):
            if not _is_email(part):
                continue
            if level > MAX_LEVELS:
                problems.append(f"Emails are attached inside each other more than {MAX_LEVELS} levels deep.")
            elif len(attached) == MAX_ATTACHED_EMAILS:
                problems.append(f"More than {MAX_ATTACHED_EMAILS} emails are attached. The rest were not read.")
            else:
                try:
                    inner = _attached_message(part)
                    attached.append(_build(inner).model_copy(update={"is_attached": True}))
                    waiting.append((inner, level + 1))
                except Exception:  # as in _parse, hostile input can fail in many ways
                    problems.append("An attached email is damaged and can't be read.")
    unread = [problem for e in (email, *attached) for problem in e.unread]
    return email, attached, list(dict.fromkeys(unread + problems))


def _parse(raw):
    if len(raw) > MAX_BYTES:
        raise EmailParseError("email is larger than 25 MB")
    try:
        msg = message_from_bytes(raw, policy=MAIL_POLICY)
        if not msg.keys():
            raise EmailParseError("no email headers found")
        return msg, _build(msg)
    except EmailParseError:
        raise
    except Exception as error:  # hostile input can break the parser in many ways
        raise EmailParseError(f"could not parse email: {type(error).__name__}") from error


def _build(msg):
    if sum(1 for _ in msg.walk()) > MAX_PARTS:
        raise EmailParseError("it has too many parts")
    if sum(len(value) for _, value in msg.raw_items()) > MAX_ALL_HEADERS:
        raise EmailParseError("its headers are too long")
    hidden = {}
    subject = _split_invisible(_header(msg, "Subject"), hidden)

    plain, html = [], []
    attachments = []
    for part in _leaf_parts(msg):
        if _is_attachment(part):
            attachments.append(_hash_attachment(part))
        if not _is_body_text(part):
            continue
        if part.get_content_type() == "text/html":
            html.append(_decode_text(part))
        else:
            plain.append(_decode_text(part))

    if sum(map(len, plain + html)) > MAX_TEXT:
        raise EmailParseError("it has too much text")
    reader = read_html("\n".join(html))
    for method, pieces in reader.hidden.items():
        hidden.setdefault(method, []).extend(pieces)

    plain_text = _split_invisible("\n".join(plain), hidden)
    html_text = _split_invisible("".join(reader.visible), hidden)
    hidden_text = [HiddenText(method=method, text=text)
                   for method, pieces in hidden.items()
                   if (text := _tidy(INVISIBLE.sub("", "".join(pieces))))]

    found = list(reader.urls)
    found += _urls_in(plain_text, "text")
    # A URL shown as link text is not where the link goes. In a phishing email it
    # is often the real address of the company being impersonated.
    shown = {url for text, _ in reader.links for url, _ in _urls_in(text, "link text")}
    found += [(url, "link text" if url in shown else source)
              for url, source in _urls_in(html_text, "text")]
    for item in hidden_text:
        found += _urls_in(item.text, "hidden text")
    # A link can pass through another site: https://news.example/go?to=https://two.example
    known = {url for url, _ in found}
    inside = [inner for url in known for inner in _urls_in(unquote(unquote(url[8:])), "inside another link")]
    found += sorted(inner for inner in inside if inner[0] not in known)
    tricks = list(reader.tricks)
    if any(map(is_disguised, URL_IN_TEXT.findall(plain_text + html_text))):
        tricks.append(DISGUISED)

    from_name, from_address = (_addresses(msg, "From") or [("", "")])[0]
    from_domain = _domain(from_address)
    reply_to = [address for _, address in _addresses(msg, "Reply-To")]

    return ParsedEmail(
        subject=_tidy(subject),
        from_name=from_name,
        from_address=from_address,
        from_domain=from_domain,
        reply_to=reply_to,
        reply_to_mismatch=any(not same_site(_domain(a), from_domain) for a in reply_to),
        return_path=_header(msg, "Return-Path").strip("<> "),
        to=[address for _, address in _addresses(msg, "To")],
        date=_header(msg, "Date"),
        message_id=_header(msg, "Message-ID"),
        network_message_id=_header(msg, "X-MS-Exchange-Organization-Network-Message-Id"),
        sender_ip=_sender_ip(_header(msg, "Received")),
        auth=_auth_results(_header(msg, "Authentication-Results")),
        headers=[Header(name=_clean(k), value=_clean(v)) for k, v in msg.items()],
        plain_text=_tidy(plain_text),
        html_text=_tidy(html_text),
        hidden_text=hidden_text,
        # dict.fromkeys removes duplicates and keeps the order
        urls=[Url(url=url, domain=domain_of(url), source=source)
              for url, source in dict.fromkeys(found)],
        links=[Link(text=_tidy(text), url=url, mismatch=_link_mismatch(text, url))
               for text, url in reader.links],
        attachments=attachments,
        tricks=list(dict.fromkeys(tricks)),
        unread=_unread(msg, html_text or plain_text, reader.urls),
    )


# Headers

def _clean(value):
    """Replace characters that can't be stored as valid Unicode."""
    return str(value).encode("utf-8", "replace").decode("utf-8")


def _header(msg, name):
    """Return the first (topmost) header with this name, or ""."""
    return _clean(msg.get(name, ""))


def _addresses(msg, name):
    header = msg.get(name)
    if header is None:
        return []
    found = [(_clean(a.display_name), _clean(a.addr_spec))
             for a in getattr(header, "addresses", ()) if a.domain]
    return found or [parseaddr(_clean(header))]


def _domain(address):
    return address.rpartition("@")[2].lower() if "@" in address else ""


def same_site(a, b):
    """True if the domains are equal or one is a subdomain of the other."""
    return a == b or a.endswith("." + b) or b.endswith("." + a)


def _auth_results(header):
    """Read SPF, DKIM and DMARC from the topmost Authentication-Results header.

    Mail servers add headers at the top, so lower copies may be forged by the
    sender. If a result appears twice, a non-pass result wins.
    """
    header = re.sub(r'"[^"]*"', "", header[:10_000].lower())
    header = re.sub(r"\([^()]*\)", "", header)  # comments
    results = {}
    for section in header.split(";"):
        if match := re.match(r"\s*(spf|dkim|dmarc)\s*=\s*([a-z]+)", section):
            name, value = match.groups()
            if results.get(name, "pass") == "pass":
                results[name] = value
    return AuthResults(**results)


def _sender_ip(received):
    """Return the IP that connected to our mail server, or ""."""
    match = re.search(r"\[(?:ipv6:)?([0-9a-f:.]+)\]", received, re.IGNORECASE)
    try:
        return str(ipaddress.ip_address(match.group(1))) if match else ""
    except ValueError:
        return ""


# Body and attachments

def _leaf_parts(part):
    """Yield the parts that hold content. An attached email is one part."""
    if part.is_multipart() and part.get_content_maintype() == "multipart":
        for child in part.get_payload():
            yield from _leaf_parts(child)
    else:
        yield part


# Files that can hold a whole message, in formats we can't read.
UNREADABLE_TYPES = {
    "application/vnd.ms-outlook": "An attached Outlook .msg file", "application/ms-tnef": "An Outlook winmail.dat file",
    "application/pkcs7-mime": "A signed or encrypted message", "application/x-pkcs7-mime": "A signed or encrypted message",
    "application/pgp-encrypted": "An encrypted message", "message/partial": "One piece of a split message",
    "message/external-body": "A message stored somewhere else", "application/ics": "A calendar invitation",
    "text/calendar": "A calendar invitation"}
UNREADABLE_NAMES = {
    ".msg": "An attached Outlook .msg file", ".oft": "An attached Outlook .oft file", "winmail.dat": "An Outlook winmail.dat file",
    ".p7m": "A signed or encrypted message", ".ics": "A calendar invitation", ".emlx": "An attached Apple Mail file",
    ".mht": "A saved web page", ".mhtml": "A saved web page"}
# The start of an email: two or more headers, one of them From, Subject or Received.
LOOKS_LIKE_EMAIL = re.compile(rb"\s*(?:From [^\n]*\n)?(?=(?:[^\n]+\n)*?(?:from|subject|received):)"
                              rb"(?:[a-z][\w-]*:[^\n]*\n(?:[ \t][^\n]*\n)*){2}", re.IGNORECASE)


def _names(part):
    """Every file name this part goes by. It can have two, and mail apps differ on which they use."""
    names = [part.get_filename(), collapse_rfc2231_value(part.get_param("name") or "")]
    return [str(name).strip().rstrip(".").lower() for name in names if name]


def _is_email(part):
    """True if this part is an attached email, whatever it is called."""
    return (part.get_content_type() in ("message/rfc822", "message/global")
            or any(name.endswith(".eml") for name in _names(part))
            or (_is_attachment(part) and bool(LOOKS_LIKE_EMAIL.match(_part_bytes(part)[:4000]))))


def _unread(msg, text, urls):
    """List what could hold a message that we can't read. With any of these, "benign" isn't safe to say."""
    parts = [part for part in _leaf_parts(msg) if _is_attachment(part) and not _is_email(part)]
    found = []
    for part in parts:
        if _is_body_text(part):
            continue  # already read as part of the message
        kind = UNREADABLE_TYPES.get(part.get_content_type()) or next(
            (what for ending, what in UNREADABLE_NAMES.items() for name in _names(part) if name.endswith(ending)), "")
        if kind:
            found.append(f"{kind} can't be read. If you can, save the original email as .eml.")
    has_email = any(_is_email(part) for part in _leaf_parts(msg))
    if sum(c.isalnum() for c in text) < 20 and not has_email and (parts or any(s == "image" for _, s in urls)):
        found.append("The email has almost no text. Its message may be in an image or file, which can't be read.")
    return list(dict.fromkeys(found))


def _attached_message(part):
    """Return the email inside this part as a message object."""
    if part.is_multipart():
        msg = part.get_payload(0)
        # The standard forbids encoding an attached email, but some programs do it.
        encoding = str(part.get("Content-Transfer-Encoding", "")).strip().lower()
        decode = {"base64": base64.b64decode, "quoted-printable": quopri.decodestring}.get(encoding)
        if decode:
            msg = message_from_bytes(decode(msg.as_bytes()), policy=MAIL_POLICY)
    else:
        msg = message_from_bytes(part.get_payload(decode=True) or b"", policy=MAIL_POLICY)
    if not msg.get("From") and not msg.get("Subject"):
        raise ValueError("not an email")
    return msg


def _is_attachment(part):
    if part.get_content_maintype() == "multipart":
        return False  # a multipart with no parts inside is malformed: read it as text
    return (part.get_content_type() not in ("text/plain", "text/html")
            or part.get_content_disposition() == "attachment"
            or bool(part.get_filename()))


def _is_body_text(part):
    """Inline text counts as body text even if it has a file name.

    Otherwise a sender could hide the message by naming the body part.
    """
    return (part.get_content_maintype() in ("text", "multipart")
            and part.get_content_disposition() != "attachment")


def _part_bytes(part):
    if part.is_multipart():  # an attached email
        return b"".join(child.as_bytes() for child in part.get_payload())
    return part.get_payload(decode=True) or b""


def _hash_attachment(part):
    data = _part_bytes(part)
    return Attachment(
        name=_clean(part.get_filename() or "(no name)"),
        content_type=part.get_content_type(),
        size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
    )


def _decode_text(part):
    data = _part_bytes(part)
    try:
        return _clean(data.decode(part.get_content_charset() or "utf-8", "replace"))
    except (LookupError, ValueError):  # unknown or unusable charset
        return data.decode("utf-8", "replace")


def _split_invisible(text, hidden):
    """Remove invisible characters, recording any text they spelled out."""
    for run in TAG_CHARS.findall(text):
        decoded = "".join(chr(ord(c) - 0xE0000) for c in run)
        decoded = "".join(c for c in decoded if c.isprintable())
        hidden.setdefault("invisible characters", []).append(decoded)
    return INVISIBLE.sub("", TAG_CHARS.sub("", text))


def _tidy(text):
    """Collapse spaces and drop empty lines."""
    lines = (" ".join(line.split()) for line in text.splitlines())
    return "\n".join(line for line in lines if line)


# URLs

def _urls_in(text, source):
    urls = (normalize_url(m.rstrip(".,;:!?)]}")) for m in URL_IN_TEXT.findall(text)
            if source != "inside another link" or m[:4].lower() == "http")
    return [(url, source) for url in urls if url]


def domain_of(url):
    """The domain a link goes to, or ""."""
    if url[:7].lower() == "mailto:":
        return _domain(url.partition("?")[0])
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:  # links that aren't web addresses can be anything
        return ""


def _link_mismatch(text, url):
    """True if the link text names a domain that isn't where the link goes."""
    text = INVISIBLE.sub("", text)[:500].lower()
    shown = [d for d in DOMAIN_IN_TEXT.findall(text)
             if d.rpartition(".")[2] not in FILE_EXTENSIONS]
    return any(not same_site(domain, domain_of(url)) for domain in shown)
