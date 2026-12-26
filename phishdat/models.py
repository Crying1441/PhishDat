"""Data models shared by every step of the pipeline."""

from pydantic import BaseModel


class Header(BaseModel):
    name: str
    value: str


class AuthResults(BaseModel):
    """SPF, DKIM and DMARC results, or "missing" when not reported."""

    spf: str = "missing"
    dkim: str = "missing"
    dmarc: str = "missing"


class Url(BaseModel):
    url: str
    domain: str
    source: str  # link, form, image, text, link text or hidden text


class Link(BaseModel):
    """A clickable link, with the text the reader sees."""

    text: str
    url: str
    mismatch: bool  # the text shows one domain, but the link goes to another


class HiddenText(BaseModel):
    method: str
    text: str


class Attachment(BaseModel):
    name: str
    content_type: str
    size: int
    sha256: str


class ParsedEmail(BaseModel):
    subject: str
    from_name: str
    from_address: str
    from_domain: str
    reply_to: list[str]
    reply_to_mismatch: bool
    return_path: str
    to: list[str]
    date: str
    message_id: str
    network_message_id: str  # Defender's ID, when the header is present
    sender_ip: str
    auth: AuthResults
    headers: list[Header]
    plain_text: str  # from text/plain parts
    html_text: str  # visible text from text/html parts
    hidden_text: list[HiddenText]
    urls: list[Url]
    links: list[Link]
    attachments: list[Attachment]


class Indicator(BaseModel):
    type: str  # domain, ip, url or file
    value: str


class Enrichment(BaseModel):
    """What a threat intel source says about one indicator."""

    indicator: Indicator
    verdict: str  # malicious, suspicious, clean or unknown
    detail: str
    source: str


class KqlQuery(BaseModel):
    title: str
    kql: str
    test_kql: str  # same query, with fake rows to run in Azure Data Explorer
    expected_test_rows: int


class BlockSuggestion(BaseModel):
    """A draft Tenant Allow/Block List entry. PhishDat never submits it."""

    entry_type: str  # Spoofed sender, Email address, URL, File or IP address
    value: str
    expires: str
    reason: str
    caution: str
    status: str = "pending analyst approval"


class TriageResult(BaseModel):
    email: ParsedEmail
    enrichment: list[Enrichment]
    queries: list[KqlQuery]
    suggestions: list[BlockSuggestion]
    notes: list[str]  # anything left out, and why
