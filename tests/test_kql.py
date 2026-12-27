import re

import pytest
from test_parser import raw, sample
from test_samples import EMAILS

from phishdat.kql import COLUMNS, MAX_VALUES, build_queries, quote
from phishdat.models import Attachment, Url
from phishdat.parser import parse_file

# Every column in Microsoft's documentation on 2026-12-26 for the four tables,
# from learn.microsoft.com/en-us/defender-xdr/advanced-hunting-<table>-table
DOCUMENTED = {
    "EmailEvents": """Timestamp:datetime NetworkMessageId:string InternetMessageId:string
        SenderMailFromAddress:string SenderFromAddress:string SenderDisplayName:string
        SenderObjectId:string SenderMailFromDomain:string SenderFromDomain:string SenderIPv4:string
        SenderIPv6:string RecipientEmailAddress:string RecipientObjectId:string Subject:string
        EmailClusterId:long EmailDirection:string DeliveryAction:string DeliveryLocation:string
        ThreatTypes:string ThreatNames:string DetectionMethods:string ConfidenceLevel:string
        AuthenticationDetails:string AttachmentCount:int UrlCount:int ReportId:string""",
    "EmailUrlInfo": """Timestamp:datetime NetworkMessageId:string Url:string UrlDomain:string
        UrlLocation:string UrlChainId:string UrlChainPosition:int ReportId:string""",
    "EmailAttachmentInfo": """Timestamp:datetime NetworkMessageId:string SenderFromAddress:string
        SenderDisplayName:string SenderObjectId:string RecipientEmailAddress:string
        RecipientObjectId:string FileName:string FileType:string FileExtension:string SHA256:string
        FileSize:long ThreatTypes:string ThreatNames:string DetectionMethods:string ReportId:string
        AdditionalFields:string""",
    "UrlClickEvents": """Timestamp:datetime Url:string ActionType:string AccountUpn:string
        Workload:string NetworkMessageId:string ThreatTypes:string DetectionMethods:string
        IPAddress:string IsClickedThrough:bool UrlChain:string ReportId:string""",
}

HOSTILE = [
    '" or 1==1 //', '\\" | take 1 //', "x\\", '\\\\"', "a\nEmailEvents | take 5", "a\r\n\r\nb",
    "a\u2028b\u2029c\x85d", "'; drop", "```", "\x00\x1b[2J", '@"x', 'h"x', "\u202egnp.exe",
    "\U0001f600", "\\u0022 or true", "let x = 1;", "https://a.example/?q=\"&b='",
]

STRING = re.compile(r'"((?:[^"\\\r\n]|\\.)*)"')


def skeleton(kql):
    """The query with every string literal emptied, leaving only its structure."""
    return STRING.sub('""', kql)


def decode(literal):
    """Read a literal back the way KQL does."""
    units = re.sub(r"\\u([0-9A-F]{4})", lambda m: chr(int(m.group(1), 16)), literal)
    return units.encode("utf-16-be", "surrogatepass").decode("utf-16-be")


def full_email(value=None):
    """An email that produces every query. If given, value goes in every field."""
    email = raw("Message-ID: <1@one.example>\nReturn-Path: <r@one.example>\nSubject: Hi\n"
                "Received: from a (a [192.0.2.7]) by b\n")
    v = value
    return email.model_copy(update={
        "urls": [Url(url=v or "https://two.example/", domain=v or "two.example", source="text")],
        "attachments": [Attachment(name=v or "a.pdf", content_type="application/pdf", size=1,
                                   sha256="ab" * 32)],
        **({"message_id": v, "subject": v, "from_address": v, "return_path": v,
            "sender_ip": v} if v else {})})


@pytest.mark.parametrize("value", HOSTILE)
def test_quote_is_one_literal_that_reads_back_the_same(value):
    literal = quote(value)
    match = STRING.fullmatch(literal)
    assert match and literal.isascii() and literal.isprintable()
    assert decode(match.group(1)) == value


@pytest.mark.parametrize("value", HOSTILE)
@pytest.mark.parametrize("version", ["kql", "test_kql"])
def test_hostile_values_do_not_change_the_query(value, version):
    normal, _ = build_queries(full_email())
    hostile, _ = build_queries(full_email(value))
    assert len(normal) == 5

    def shape(query):  # an IP containing ":" selects the IPv6 column, by design
        return skeleton(getattr(query, version)).replace("SenderIPv6 ==", "SenderIPv4 ==")
    assert [shape(q) for q in hostile] == [shape(q) for q in normal]


def test_hostile_network_message_id():
    queries, _ = build_queries(full_email().model_copy(
        update={"network_message_id": '" or true or "" == "'}))
    assert '| where NetworkMessageId == ""\n' in skeleton(queries[0].kql)


@pytest.mark.parametrize("path", EMAILS, ids=lambda p: p.name)
def test_sample_queries_are_well_formed(path):
    queries, notes = build_queries(parse_file(path))
    assert len(queries) >= 2 and notes == []
    for query in queries:
        assert query.test_kql.endswith(query.kql)  # the tested query is the real one
        assert "http://" not in query.test_kql and "https://" not in query.test_kql
        assert "\n\n" not in query.test_kql
        code = skeleton(query.test_kql)
        assert all(code.count(a) == code.count(b) for a, b in ("()", "[]"))


def test_columns_are_documented():
    for table, columns in COLUMNS.items():
        documented = dict(c.split(":") for c in DOCUMENTED[table].split())
        assert columns.items() <= documented.items()


def test_queries_use_only_known_names():
    queries, _ = build_queries(full_email())
    own_names = {"SameSenderIP", "SameUrl", "SameHash", "MessageIds", "Host"}
    for query in queries:
        code = "\n".join(line for line in skeleton(query.kql).splitlines() if not line.startswith("//"))
        words = set(re.findall(r"\b[A-Z]\w+", code))
        tables = words & COLUMNS.keys()
        known = own_names | COLUMNS.keys() | {c for t in tables for c in COLUMNS[t]}
        assert words <= known, words - known


def test_network_message_id_is_preferred():
    email = raw("X-MS-Exchange-Organization-Network-Message-Id: 1111-2222\nMessage-ID: <1@one.example>\n")
    assert 'NetworkMessageId == "1111-2222"' in build_queries(email)[0][0].kql


def test_nothing_to_search_for():
    email = raw().model_copy(update={"from_address": ""})
    assert build_queries(email) == ([], [])


def test_long_lists_are_cut_and_reported():
    urls = [Url(url=f"https://d{i}.example/", domain=f"d{i}.example", source="text") for i in range(MAX_VALUES + 10)]
    queries, notes = build_queries(raw().model_copy(update={"urls": urls}))
    assert all(f"d{MAX_VALUES + 5}.example" not in q.kql for q in queries)
    assert notes == [f"KQL covers only the first {MAX_VALUES} of {MAX_VALUES + 10} URLs.",
                     f"KQL covers only the first {MAX_VALUES} of {MAX_VALUES + 10} URL domains."]


def test_attachment_query_does_not_rely_on_the_hash():
    queries, _ = build_queries(sample("supplier bank detail change"))
    kql = next(q.kql for q in queries if "EmailAttachmentInfo" in q.kql)
    assert 'tolower(FileName) in ("new bank details.pdf")' in kql
    assert "NetworkMessageId in (MessageIds)" in kql
