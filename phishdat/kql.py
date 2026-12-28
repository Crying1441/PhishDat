"""Write Defender advanced hunting queries. PhishDat never runs them.

Every value from the email goes through quote(), which makes it a KQL string
literal that cannot end early or add to the query. Email values never appear in
comments. Queries have no blank lines, because the query editors treat a blank
line as the end of a query.

Column names were checked against Microsoft's documentation on 2026-12-27:
https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables
"""

import re

from .models import KqlQuery

MAX_VALUES = 200  # per list, so an email with thousands of links can't bloat a query

# The columns used here, with their documented types.
COLUMNS = {
    "EmailEvents": {
        "Timestamp": "datetime", "NetworkMessageId": "string", "InternetMessageId": "string",
        "SenderFromAddress": "string", "SenderMailFromAddress": "string",
        "SenderIPv4": "string", "SenderIPv6": "string", "RecipientEmailAddress": "string",
        "Subject": "string", "EmailDirection": "string", "DeliveryAction": "string",
        "DeliveryLocation": "string", "LatestDeliveryLocation": "string", "ThreatTypes": "string",
        "AttachmentCount": "int"},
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
    "EntraIdSignInEvents": {
        "Timestamp": "datetime", "Application": "string", "ErrorCode": "int", "AccountUpn": "string",
        "RiskLevelAggregated": "int", "IPAddress": "string", "Country": "string"},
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

    # Replies go to the reply address, and the attacker's next email may come from it.
    senders = limited((a for e in emails for a in [e.from_address, *e.reply_to]), "sender and reply addresses")
    envelopes = limited((e.return_path for e in emails), "return addresses")
    subjects = limited((e.subject for e in emails), "subjects")
    received, similar_to = (("these emails, and where they are now", "these senders or with one of these subjects")
                            if len(emails) > 1 else
                            ("this email, and where it is now", "this sender or with this subject"))

    this_message = _this_message(emails)
    # Other tables lack InternetMessageId, so look up Defender's own ID first.
    message_ids = ""
    if this_message:
        message_ids = ("let MessageIds = EmailEvents\n"
                       "    | where Timestamp > ago(30d)\n"
                       f"    | where {this_message}\n"
                       "    | distinct NetworkMessageId;\n")

    rows = _fake_rows(emails, senders, urls, domains, hashes, names)
    queries = []

    def add(title, kql, tables, expected):
        kql = f"// {title}\n{kql}"
        fake = "\n".join(_datatable(table, rows[table]) for table in tables)
        test_kql = f"// FAKE TEST DATA. Expected result: {expected} rows\n{fake}\n{kql}"
        queries.append(KqlQuery(title=title, kql=kql, test_kql=test_kql,
                                expected_test_rows=expected))

    if this_message:
        add(f"Who received {received}",
            "EmailEvents\n"
            "| where Timestamp > ago(30d)\n"
            f"| where {this_message}\n"
            "| project Timestamp, RecipientEmailAddress, SenderFromAddress, Subject,\n"
            "    DeliveryAction, DeliveryLocation, LatestDeliveryLocation, ThreatTypes,\n"
            "    NetworkMessageId",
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
        add(f"Other email from {similar_to}",
            "EmailEvents\n"
            "| where Timestamp > ago(30d)\n"
            f"| where {_any_of(similar)}\n"
            f"| extend SameSenderIP = {same_ip}\n"
            "| project Timestamp, SenderFromAddress, SenderMailFromAddress, SameSenderIP,\n"
            "    RecipientEmailAddress, Subject, DeliveryAction, LatestDeliveryLocation,\n"
            "    NetworkMessageId",
            ["EmailEvents"], expected=3)

    if senders:
        them = quote_list(senders)
        same_subject = _any_of(f"Subject endswith {quote(_without_prefixes(s))}" for s in subjects) or "false"
        # A forged or hacked sender can be a coworker, who gets lots of other mail. So internal
        # mail only counts with the same subject. An email forged to come from its own reader is no reply.
        add("Who wrote back",
            "// SameSubject = true looks like a reply. The rest is other mail to that address.\n"
            "EmailEvents\n"
            "| where Timestamp > ago(30d)\n"
            f"| where RecipientEmailAddress in~ {them}\n"
            f"| where SenderFromAddress !in~ {them}\n"
            f"| extend SameSubject = {same_subject}\n"
            "| where EmailDirection == \"Outbound\" or SameSubject\n"
            "| project Timestamp, SenderFromAddress, RecipientEmailAddress, SameSubject,\n"
            "    Subject, AttachmentCount, DeliveryAction, NetworkMessageId\n"
            "| order by SameSubject desc, Timestamp asc",
            ["EmailEvents"], expected=2)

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
        click_tables = ["EmailEvents", "UrlClickEvents"] if message_ids else ["UrlClickEvents"]
        # NetworkMessageId can be missing on a click, so match the URL as well.
        add("Who clicked the links",
            f"{message_ids}UrlClickEvents\n"
            "| where Timestamp > ago(30d)\n"
            f"| where {_any_of(clicks)}\n"
            "| project Timestamp, AccountUpn, Url, ActionType, IsClickedThrough, IPAddress,\n"
            "    NetworkMessageId",
            click_tables, expected=2)

        # tobool, because Microsoft's page calls IsClickedThrough a bool but compares it with text.
        nested = _any_of(clicks).replace("\n", "\n    ")
        add("Who signed in within a day of clicking (needs Entra ID P2)",
            "// Check SameIPAsClick = false first: that can be the attacker.\n"
            "// HighestRisk: 10 is low, 50 is medium and 100 is high.\n"
            f"{message_ids}let Clicks = UrlClickEvents\n"
            "    | where Timestamp > ago(30d)\n"
            f"    | where {nested}\n"
            "    | where ActionType == \"ClickAllowed\" or tobool(IsClickedThrough)\n"
            "    | summarize FirstClick = min(Timestamp), LastClick = max(Timestamp),\n"
            "        ClickIPs = make_set(IPAddress) by Account = tolower(AccountUpn);\n"
            "Clicks\n"
            "| join kind=inner (EntraIdSignInEvents\n"
            "    | where Timestamp > ago(30d)\n"
            "    | project Timestamp, Account = tolower(AccountUpn), Application,\n"
            "        ErrorCode, IPAddress, Country, RiskLevelAggregated) on Account\n"
            "| where Timestamp between (FirstClick .. (LastClick + 24h))\n"
            "| extend SameIPAsClick = set_has_element(ClickIPs, IPAddress)\n"
            "| summarize FirstSignIn = min(Timestamp), SignIns = countif(ErrorCode == 0),\n"
            "    FailedSignIns = countif(ErrorCode != 0),\n"
            "    Applications = make_set(Application, 10),\n"
            "    HighestRisk = max(RiskLevelAggregated)\n"
            "    by Account, FirstClick, IPAddress, Country, SameIPAsClick\n"
            "| order by SameIPAsClick asc, FirstSignIn asc",
            [*click_tables, "EntraIdSignInEvents"], expected=2)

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


def _without_prefixes(subject):
    """The part of a subject that a reply keeps: "FW: Invoice" is answered with "RE: Invoice"."""
    return re.sub(r"^(\s*(re|fwd?|aw|wg)\s*:)+\s*", "", subject, flags=re.IGNORECASE) or subject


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

def _fake_rows(emails, senders, urls, domains, hashes, names):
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
        "Subject": email.subject, "EmailDirection": "Inbound", "DeliveryAction": "Delivered",
        "DeliveryLocation": "Inbox/folder", "LatestDeliveryLocation": "Inbox/folder"}
    other_email = this_email | {
        "HoursAgo": 30, "NetworkMessageId": other_id, "InternetMessageId": "<other@fake.example>",
        "RecipientEmailAddress": "third.user@company.example"}
    unrelated = {
        "HoursAgo": 5, "NetworkMessageId": unrelated_id,
        "InternetMessageId": "<unrelated@fake.example>",
        "SenderFromAddress": "unrelated@fake.example",
        "SenderMailFromAddress": "unrelated@fake.example",
        "RecipientEmailAddress": "first.user@company.example",
        "Subject": "Unrelated fake row", "EmailDirection": "Inbound", "DeliveryAction": "Delivered"}
    reply = {
        "HoursAgo": 1, "NetworkMessageId": "33333333-3333-3333-3333-333333333333",
        "InternetMessageId": "<reply@company.example>", "SenderFromAddress": "first.user@company.example",
        "SenderMailFromAddress": "first.user@company.example", "RecipientEmailAddress": (senders or [""])[-1],
        "Subject": f"Fake reply: {_without_prefixes(email.subject)}", "EmailDirection": "Outbound",
        "DeliveryAction": "Delivered", "DeliveryLocation": "On-premises/External", "AttachmentCount": 1}
    new_topic = reply | {"NetworkMessageId": "44444444-4444-4444-4444-444444444444",
                         "SenderFromAddress": "second.user@company.example",
                         "SenderMailFromAddress": "second.user@company.example", "Subject": "Fake new topic"}
    sign_in = {"HoursAgo": 0, "AccountUpn": "first.user@company.example", "Application": "Fake Mail",
               "IPAddress": "192.0.2.10", "Country": "US"}
    elsewhere = sign_in | {"AccountUpn": "First.User@company.example", "IPAddress": "198.51.100.77",
                           "Country": "ZZ", "RiskLevelAggregated": 50}

    return {
        "EmailEvents": [
            this_email,
            this_email | {"RecipientEmailAddress": "second.user@company.example",
                          "LatestDeliveryLocation": "Quarantine"},
            other_email,
            this_email | {"HoursAgo": 24 * 45},  # too old
            unrelated,
            reply,
            new_topic,
            new_topic | {"EmailDirection": "Intra-org"}],  # a coworker's ordinary mail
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
        "EntraIdSignInEvents": [
            sign_in,
            elsewhere,
            elsewhere | {"ErrorCode": 50126},  # wrong password, counted with the row above
            elsewhere | {"HoursAgo": 5},  # before the click
            elsewhere | {"AccountUpn": "second.user@company.example"}],  # the click was blocked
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
                cells.append(str(row.get(name, 0)))
        lines.append("    " + ", ".join(cells))
    return (f"let {table} = datatable({header}) [\n" + ",\n".join(lines) + "\n]\n"
            "| extend Timestamp = ago(HoursAgo * 1h);")
