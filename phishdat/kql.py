"""Write Defender advanced hunting queries. PhishDat never runs them.

Every value from the email goes through quote(), which makes it a KQL string
literal that cannot end early or add to the query. Email values never appear in
comments. Queries have no blank lines, because the query editors treat a blank
line as the end of a query.

Column names were checked against Microsoft's documentation on 2026-12-26:
https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables
"""

from .models import KqlQuery

MAX_VALUES = 200  # per list, so an email with thousands of links can't bloat a query

# The columns used here, with their documented types.
COLUMNS = {
    "EmailEvents": {
        "Timestamp": "datetime", "NetworkMessageId": "string", "InternetMessageId": "string",
        "SenderFromAddress": "string", "SenderMailFromAddress": "string",
        "SenderIPv4": "string", "SenderIPv6": "string", "RecipientEmailAddress": "string",
        "Subject": "string", "DeliveryAction": "string", "DeliveryLocation": "string",
        "ThreatTypes": "string"},
    "EmailUrlInfo": {
        "Timestamp": "datetime", "NetworkMessageId": "string", "Url": "string",
        "UrlDomain": "string", "UrlLocation": "string"},
    "EmailAttachmentInfo": {
        "Timestamp": "datetime", "NetworkMessageId": "string", "SenderFromAddress": "string",
        "RecipientEmailAddress": "string", "FileName": "string", "SHA256": "string",
        "ThreatTypes": "string"},
    "UrlClickEvents": {
        "Timestamp": "datetime", "Url": "string", "ActionType": "string", "AccountUpn": "string",
        "NetworkMessageId": "string", "IPAddress": "string", "IsClickedThrough": "bool"},
}


def quote(value):
    """Turn any text into a KQL string literal.

    Letters, digits and harmless punctuation stay as they are. Everything else,
    including quotes, backslashes and line breaks, becomes a \\uXXXX escape. The
    colon is escaped too, so a terminal or chat app won't make a URL clickable.
    """
    safe = " !#$%&()*+,-./;<=>?@[]^_{|}~"
    escaped = ""
    for char in value:
        if char.isascii() and (char.isalnum() or char in safe):
            escaped += char
        else:  # characters above U+FFFF take two UTF-16 units
            units = char.encode("utf-16-be", "surrogatepass")
            escaped += "".join(f"\\u{units[i]:02X}{units[i + 1]:02X}"
                               for i in range(0, len(units), 2))
    return f'"{escaped}"'


def quote_list(values):
    return "(" + ", ".join(quote(v) for v in values) + ")"


def build_queries(*emails):
    """Return (queries, notes) that cover one or more emails. A query with nothing to search for is skipped."""
    notes = []

    def limited(values, what):
        values = [v for v in dict.fromkeys(values) if v]
        if len(values) > MAX_VALUES:
            notes.append(f"KQL covers only the first {MAX_VALUES} of {len(values)} {what}.")
        return values[:MAX_VALUES]

    # Leave out these: they may be the real site of an impersonated company.
    links = [u for email in emails for u in email.urls if u.source not in ("link text", "inside another link")]
    urls = limited((u.url for u in links), "URLs")
    domains = limited((u.domain for u in links), "URL domains")
    files = [a for email in emails for a in email.attachments if a.size]
    hashes = limited((a.sha256 for a in files), "attachment hashes")
    names = limited((a.name.lower() for a in files if a.name != "(no name)"), "attachment names")

    senders = limited((e.from_address for e in emails), "senders")
    envelopes = limited((e.return_path for e in emails), "return addresses")
    subjects = limited((e.subject for e in emails), "subjects")
    these, this_sender = ("these emails", "these senders or with one of these subjects") if len(emails) > 1 else (
        "this email", "this sender or with this subject")

    this_message = _this_message(emails)
    # Other tables lack InternetMessageId, so look up Defender's own ID first.
    message_ids = ""
    if this_message:
        message_ids = ("let MessageIds = EmailEvents\n"
                       "    | where Timestamp > ago(30d)\n"
                       f"    | where {this_message}\n"
                       "    | distinct NetworkMessageId;\n")

    rows = _fake_rows(emails, urls, domains, hashes, names)
    queries = []

    def add(title, kql, tables, expected):
        kql = f"// {title}\n{kql}"
        fake = "\n".join(_datatable(table, rows[table]) for table in tables)
        test_kql = f"// FAKE TEST DATA. Expected result: {expected} rows\n{fake}\n{kql}"
        queries.append(KqlQuery(title=title, kql=kql, test_kql=test_kql,
                                expected_test_rows=expected))

    if this_message:
        add(f"Who received {these}",
            "EmailEvents\n"
            "| where Timestamp > ago(30d)\n"
            f"| where {this_message}\n"
            "| project Timestamp, RecipientEmailAddress, SenderFromAddress, Subject,\n"
            "    DeliveryAction, DeliveryLocation, ThreatTypes, NetworkMessageId",
            ["EmailEvents"], expected=2)

    similar = []
    if senders:
        similar.append(_is_one_of("SenderFromAddress", senders, "~"))
    if envelopes:
        similar.append(_is_one_of("SenderMailFromAddress", envelopes, "~"))
    if subjects:
        similar.append(_is_one_of("Subject", subjects))
    if similar:
        ips = limited((e.sender_ip for e in emails), "sender IPs")
        old, new = [ip for ip in ips if ":" not in ip], [ip for ip in ips if ":" in ip]
        same_ip = " or ".join([*([_is_one_of("SenderIPv4", old)] if old else []),
                               *([_is_one_of("SenderIPv6", new)] if new else [])]) or "false"
        add(f"Other email from {this_sender}",
            "EmailEvents\n"
            "| where Timestamp > ago(30d)\n"
            f"| where {_any_of(similar)}\n"
            f"| extend SameSenderIP = {same_ip}\n"
            "| project Timestamp, SenderFromAddress, SenderMailFromAddress, SameSenderIP,\n"
            "    RecipientEmailAddress, Subject, DeliveryAction, NetworkMessageId",
            ["EmailEvents"], expected=3)

    if domains:
        add("Email that links to the same domains",
            "EmailUrlInfo\n"
            "| where Timestamp > ago(30d)\n"
            f"| where UrlDomain in~ {quote_list(domains)}\n"
            f"| extend SameUrl = Url in {quote_list(urls)}\n"
            "| join kind=inner (EmailEvents\n"
            "    | where Timestamp > ago(30d)\n"
            "    | project NetworkMessageId, RecipientEmailAddress, SenderFromAddress, Subject,\n"
            "        DeliveryAction) on NetworkMessageId\n"
            "| project Timestamp, Url, UrlLocation, SameUrl, RecipientEmailAddress,\n"
            "    SenderFromAddress, Subject, DeliveryAction, NetworkMessageId",
            ["EmailEvents", "EmailUrlInfo"], expected=3)

        clicks = [f"Url in {quote_list(urls)}",
                  f"tostring(parse_url(Url).Host) in~ {quote_list(domains)}"]
        if message_ids:
            clicks.append("NetworkMessageId in (MessageIds)")
        # NetworkMessageId can be missing on a click, so match the URL as well.
        add("Who clicked the links",
            f"{message_ids}UrlClickEvents\n"
            "| where Timestamp > ago(30d)\n"
            f"| where {_any_of(clicks)}\n"
            "| project Timestamp, AccountUpn, Url, ActionType, IsClickedThrough, IPAddress,\n"
            "    NetworkMessageId",
            ["EmailEvents", "UrlClickEvents"] if message_ids else ["UrlClickEvents"], expected=2)

    if hashes:
        matches = [f"SHA256 in~ {quote_list(hashes)}"]
        if names:
            matches.append(f"tolower(FileName) in {quote_list(names)}")
        if message_ids:
            matches.append("NetworkMessageId in (MessageIds)")
        # Microsoft says SHA256 is usually empty here, so match on more than the hash.
        add("Email with the same attachments",
            f"{message_ids}EmailAttachmentInfo\n"
            "| where Timestamp > ago(30d)\n"
            f"| where {_any_of(matches)}\n"
            f"| extend SameHash = SHA256 in~ {quote_list(hashes)}\n"
            "| project Timestamp, FileName, SHA256, SameHash, SenderFromAddress,\n"
            "    RecipientEmailAddress, ThreatTypes, NetworkMessageId",
            ["EmailEvents", "EmailAttachmentInfo"] if message_ids else ["EmailAttachmentInfo"],
            expected=2 if names or message_ids else 1)

    return queries, notes


def _any_of(conditions):
    return "\n    or ".join(conditions)


def _is_one_of(column, values, ignore_case=""):
    """Compare a column with one value or a list. ignore_case is "~" or ""."""
    if len(values) == 1:
        return f"{column} {'=~' if ignore_case else '=='} {quote(values[0])}"
    return f"{column} in{ignore_case} {quote_list(values)}"


def _this_message(emails):
    """Return a condition that matches exactly these emails, or ""."""
    network_ids = list(dict.fromkeys(e.network_message_id for e in emails if e.network_message_id))
    bare = dict.fromkeys(e.message_id.strip().strip("<>") for e in emails if not e.network_message_id)
    message_ids = [form for one in bare if one for form in (f"<{one}>", one)]
    conditions = [_is_one_of("NetworkMessageId", network_ids)] if network_ids else []
    if message_ids:
        conditions.append(f"InternetMessageId in {quote_list(message_ids)}")
    return " or ".join(conditions)


# Fake rows for testing in Azure Data Explorer

def _fake_rows(emails, urls, domains, hashes, names):
    """Rows built from the first email, plus an old row and an unrelated row to be filtered out."""
    fields = ("network_message_id", "message_id", "from_address", "return_path", "sender_ip", "subject")
    email = emails[0].model_copy(update={  # if the first email lacks something, use the next one's
        field: next((getattr(e, field) for e in emails if getattr(e, field)), "") for field in fields})
    this_id = email.network_message_id or "11111111-1111-1111-1111-111111111111"
    other_id = "22222222-2222-2222-2222-222222222222"
    unrelated_id = "99999999-9999-9999-9999-999999999999"
    url, domain = (urls or [""])[0], (domains or [""])[0]
    ip_column = "SenderIPv6" if ":" in email.sender_ip else "SenderIPv4"

    this_email = {
        "HoursAgo": 2, "NetworkMessageId": this_id, "InternetMessageId": email.message_id.strip(),
        "SenderFromAddress": email.from_address, "SenderMailFromAddress": email.return_path,
        ip_column: email.sender_ip, "RecipientEmailAddress": "first.user@company.example",
        "Subject": email.subject, "DeliveryAction": "Delivered", "DeliveryLocation": "Inbox/folder"}
    other_email = this_email | {
        "HoursAgo": 30, "NetworkMessageId": other_id, "InternetMessageId": "<other@fake.example>",
        "RecipientEmailAddress": "third.user@company.example"}
    unrelated = {
        "HoursAgo": 5, "NetworkMessageId": unrelated_id,
        "InternetMessageId": "<unrelated@fake.example>",
        "SenderFromAddress": "unrelated@fake.example",
        "SenderMailFromAddress": "unrelated@fake.example",
        "RecipientEmailAddress": "first.user@company.example",
        "Subject": "Unrelated fake row", "DeliveryAction": "Delivered"}

    return {
        "EmailEvents": [
            this_email,
            this_email | {"RecipientEmailAddress": "second.user@company.example"},
            other_email,
            this_email | {"HoursAgo": 24 * 45},  # too old
            unrelated],
        "EmailUrlInfo": [
            {"HoursAgo": 2, "NetworkMessageId": this_id, "Url": url, "UrlDomain": domain,
             "UrlLocation": "Body"},
            {"HoursAgo": 30, "NetworkMessageId": other_id,
             "Url": f"https://{domain}/fake-other-page", "UrlDomain": domain, "UrlLocation": "Body"},
            {"HoursAgo": 5, "NetworkMessageId": unrelated_id, "Url": "https://unrelated.example/",
             "UrlDomain": "unrelated.example", "UrlLocation": "Body"}],
        "UrlClickEvents": [
            {"HoursAgo": 1, "Url": url, "ActionType": "ClickAllowed", "NetworkMessageId": this_id,
             "AccountUpn": "first.user@company.example", "IPAddress": "192.0.2.10",
             "IsClickedThrough": True},
            {"HoursAgo": 1, "Url": url, "ActionType": "ClickBlocked", "NetworkMessageId": "",
             "AccountUpn": "second.user@company.example", "IPAddress": "192.0.2.11"},
            {"HoursAgo": 1, "Url": "https://unrelated.example/", "ActionType": "ClickAllowed",
             "NetworkMessageId": unrelated_id, "AccountUpn": "first.user@company.example",
             "IPAddress": "192.0.2.10"}],
        "EmailAttachmentInfo": [
            {"HoursAgo": 2, "NetworkMessageId": this_id, "SHA256": "",
             "FileName": (names or ["fake-name.txt"])[0], "SenderFromAddress": email.from_address,
             "RecipientEmailAddress": "first.user@company.example"},
            {"HoursAgo": 30, "NetworkMessageId": other_id, "SHA256": (hashes or [""])[0],
             "FileName": "fake-renamed-file.txt", "SenderFromAddress": email.from_address,
             "RecipientEmailAddress": "third.user@company.example"},
            {"HoursAgo": 5, "NetworkMessageId": unrelated_id, "SHA256": "",
             "FileName": "fake-unrelated.txt", "SenderFromAddress": "unrelated@fake.example",
             "RecipientEmailAddress": "first.user@company.example"}],
    }


def _datatable(table, rows):
    """Define a fake table. Timestamp is computed so the rows never go out of date."""
    columns = {"HoursAgo": "int"} | {name: kind for name, kind in COLUMNS[table].items()
                                     if name != "Timestamp"}
    header = ", ".join(f"{name}:{kind}" for name, kind in columns.items())
    lines = []
    for row in rows:
        cells = []
        for name, kind in columns.items():
            if kind == "string":
                cells.append(quote(row.get(name, "")))
            elif kind == "bool":
                cells.append("true" if row.get(name) else "false")
            else:
                cells.append(str(row[name]))
        lines.append("    " + ", ".join(cells))
    return (f"let {table} = datatable({header}) [\n" + ",\n".join(lines) + "\n]\n"
            "| extend Timestamp = ago(HoursAgo * 1h);")
