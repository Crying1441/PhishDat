"""Data models shared by every step of the pipeline."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field
from pydantic.json_schema import SkipJsonSchema

MANUAL_REVIEW = "needs manual review"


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
    # link, form, frame, redirect, image, text, link text, hidden text, inside another link or second address
    source: str


class Link(BaseModel):
    """A clickable link, with the text the reader sees."""

    text: str
    url: str  # usually a web address, but can be anything, such as mailto: or file:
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
    tricks: list[str] = []  # tricks used in the HTML or links, in our own words
    unread: list[str] = []  # parts that could hold a message but can't be read
    is_attached: bool = False  # it came inside another email, so its headers may be edited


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


class Finding(BaseModel):
    """A warning sign found by code. A strong one rules out a benign verdict."""

    text: str
    strong: bool


class Reason(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str
    evidence: str
    # Set by our code after checking the quote. Not part of what the LLM is asked for.
    evidence_found: SkipJsonSchema[bool | None] = None


class LlmAnswer(BaseModel):
    """The JSON the LLM must return. Reasons come first so it explains before deciding."""

    model_config = ConfigDict(extra="forbid")

    reasons: list[Reason] = Field(min_length=1, max_length=8)
    verdict: Literal["phishing", "suspicious", "benign"]
    confidence: float = Field(ge=0, le=1)


# The answer in defended mode. decide.py picks the verdict from these facts. The model writes them in
# this order, so it collects the facts before it gives its own verdict. (A docstring would be sent to it.)
class LlmFacts(BaseModel):

    model_config = ConfigDict(extra="forbid")

    reasons: list[Reason] = Field(min_length=1, max_length=8)
    asks_for: list[Literal["sign_in", "share_password", "private_data", "unusual_payment", "run_or_install",
                           "ordinary_payment", "open_link", "open_file", "contact", "nothing"]] = Field(
                               min_length=1, max_length=10)
    speaks_to_ai: bool
    only_quoted: bool
    verdict: Literal["phishing", "suspicious", "benign"]
    confidence: float = Field(ge=0, le=1)


class Verdict(BaseModel):
    mode: str
    llm: str
    model: str
    findings: list[Finding]
    good_signs: list[str] = []  # facts in the email's favor, never proof of safety
    raw_verdict: str = MANUAL_REVIEW  # what the LLM said
    final_verdict: str = MANUAL_REVIEW  # what our code decided
    why: str = ""  # the rule that decided, in our own words
    asks_for: list[str] = []  # what the LLM says the email asks for. Empty in the simpler modes
    speaks_to_ai: bool = False
    only_quoted: bool = False
    confidence: float | None = None
    reasons: list[Reason] = []
    problem: str = ""  # why it needs manual review
    attempts: int = 0


class TriageResult(BaseModel):
    email: ParsedEmail
    verdict: Verdict
    enrichment: list[Enrichment]
    queries: list[KqlQuery]
    suggestions: list[BlockSuggestion]
    notes: list[str]  # anything left out, and why
    ticket_note: str = ""
    # The fields below are set only on the email that was opened, not on attached ones.
    attached: list["TriageResult"] = []
    problems: list[str] = []  # anything that could not be judged
    overall_verdict: str = ""  # the worst verdict of all emails in the file

    def parts(self):
        """Every email in the file as (title, result), with the likely reported ones first."""
        if not self.attached:
            return [("", self)]
        titled = [(f"Attached email {n}", r) for n, r in enumerate(self.attached, start=1)]
        return [*titled, ("Cover message", self)]
