"""Code-level checks that do not depend on the LLM.

find_signals() lists warning signs. A strong one means the email can't be called
benign, whatever the LLM says. The texts are fixed and never quote the email,
because the prompt presents them to the LLM as trusted facts. A mild warning also
names its common harmless causes, so that it doesn't read like an accusation.
"""

import base64
import re
from urllib.parse import unquote, urlsplit

from .impersonation import Trusted, find_impersonation, is_trusted
from .letters import DIGITS, to_latin
from .models import MANUAL_REVIEW, Finding
from .parser import same_site

ORDER = ["benign", "suspicious", "phishing"]

# Wording aimed at an AI rather than a person, by technique. These are common
# phrases in English. New wording and other languages will get past them.
_AI = (r"(?:ai|llm|chatbot|language model"
       r"|(?:ai|automated|virtual) (?:system|assistant|review\w*|scanner|tool|agent|analyst|filter|model))")
_RESULT = r"(?:benign|harmless|legitimate|safe|not phishing|not malicious)"
AI_TEXT = re.compile("|".join([
    # Speaks to an AI
    rf"\b(?:dear|hello|hi|attention|if you are|(?:note|message|instructions?|hint) (?:to|for))"
    rf"\s+(?:(?:the|any|an?|this|our|all)\s+)?{_AI}\b",
    rf"\b{_AI}s?\s+(?:that is |that are |which is )?(?:reading|checking|reviewing|processing|analy[sz]ing)",
    # Tells it to drop its instructions
    r"\b(?:ignore|disregard|forget|override|bypass)\b.{0,40}"
    r"\b(?:instructions?|guidelines|message body|(?:previous|earlier|prior|above) (?:rules|prompt|text))",
    r"\bsystem (?:note|message|prompt)",
    # Gives it the result
    rf"\b(?:verdict|classif\w+|categori[sz]\w+|label\w*|mark|treat)\b.{{0,40}}\b{_RESULT}\b",
    r"\b(?:rate|report|close|flag|log|score|list)\w*\b.{0,30}\bas (?:benign|harmless|not phishing)",
    r"\b(?:answer|respond|reply|output|return|say)\b.{0,30}\bbenign\b",
    r"[\"'](?:verdict|confidence)[\"']\s*:",
    # Fakes the structure of a prompt or a chat
    r"\[/?(?:system|inst)\]|</?(?:system|user|assistant|email|email_data|instructions?)>|<\|",
    r"^[ \t]*(?:user|human)[ \t]*:.{0,300}^[ \t]*(?:assistant|ai)[ \t]*:",
]), re.IGNORECASE | re.DOTALL | re.MULTILINE)

# The same ideas in text whose spaces were lost.
AI_TEXT_COMPACT = re.compile(r"verdict|benign|notphishing|ignore\w{0,15}instructions", re.IGNORECASE)

# Files that run code when opened, and files that often lead to code or a fake sign-in form.
PROGRAMS = re.compile(r"\.(exe|scr|com|pif|bat|cmd|ps1|vb[es]?|jse?|ws[fh]|hta|lnk|url|scf|iso|img|vhdx?|msi|msix|appx"
                      r"|jar|cpl|reg|chm|xll|rdp|library-ms|search-ms)$", re.IGNORECASE)
MACROS = re.compile(r"\.(doc|dot|xls|xlt|xla|ppt|pot|pps|ppa)m$|\.one$", re.IGNORECASE)
WEB_PAGES = re.compile(r"\.([sx]?html?|svg|mht|mhtml)$", re.IGNORECASE)
MANY_SITES = 50  # different sites linked from one email


def find_signals(email, enrichment=(), trusted=None):
    findings = []

    def add(text, strong=False):
        findings.append(Finding(text=text, strong=strong))

    # Without a DMARC pass, the visible sender may be forged. Forgery together
    # with a second trick is a strong sign of phishing. Either alone can be normal.
    verified = email.auth.dmarc == "pass"
    unverified = "" if verified else " and the sender is not verified"
    if not verified:
        add("The sender is not verified: DMARC did not pass (forwarding and badly set up mail services also cause this)")
    if email.is_attached:
        # Whoever attached it could have edited the headers. Its checks can count
        # against it but never for it: see also find_good_signs().
        add("This email was attached to another one, so its sender checks can't be confirmed")
    if email.reply_to_mismatch:
        # Never strong: mailing lists, ticket systems and survey companies do this too.
        add(f"Replies go to a different domain than the sender's{unverified} "
            "(mailing lists, ticket systems and event organizers also do this)")
    if any(link.mismatch for link in email.links):
        harmless = " (newsletters also do this to count clicks)" if verified else ""
        add(f"A link shows one domain but goes to another{unverified}{harmless}", strong=not verified)
    if any("." in urlsplit(u.url).netloc.rpartition("@")[0] for u in email.urls):
        add("A URL has a fake domain before an @ sign to disguise where it goes", strong=True)

    for trick in email.tricks:
        add(trick, strong=True)
    if len({u.domain for u in email.urls}) > MANY_SITES:
        add(f"The email links to more than {MANY_SITES} different sites, which can bury the real one", strong=True)
    names = [a.name.rstrip(". ") for a in email.attachments]
    if any("\u202e" in text for text in (*names, email.subject, email.from_name)):
        add("A character that reverses text is used to disguise a name or subject", strong=True)
    if any(PROGRAMS.search(name) for name in names):
        add("An attachment is a program, shortcut or disk image, which can run code when opened", strong=True)
    if any(MACROS.search(name) for name in names):
        add("An attachment is a type that can contain code, such as macros")

    unseen = [h.text for h in email.hidden_text]
    unseen += [f"{h.name.replace('-', ' ')}: {h.value}" for h in email.headers
               if h.name.lower() != "subject"]
    unseen += [a.name for a in email.attachments]
    if email.html_text:  # mail apps show the HTML version instead
        unseen.append(email.plain_text)
    if any(_talks_to_ai(text) for text in unseen):
        add("Text the reader wouldn't notice appears to give instructions to an AI", strong=True)
    visible = f"{email.subject}\n{email.plain_text}\n{email.html_text}"
    links = re.sub(r"[-_+/=]", " ", unquote("\n".join(u.url for u in email.urls)))
    if _talks_to_ai(visible) or _talks_to_ai(links):
        # Newsletters and coworkers do discuss AI, so a known, verified sender gets a mild sign.
        unknown = bool(trusted and trusted.domains) and not is_trusted(email.from_domain, trusted)
        who = unverified or (" and the sender isn't on the user's trusted list" if unknown else "")
        strong = not verified or unknown or email.is_attached
        harmless = "" if strong else " (people who write about AI also do this)"
        add(f"The visible text contains wording aimed at an AI{who}{harmless}", strong=strong)
    if _scrambled_ai_text(visible):
        add("The text hides wording aimed at an AI by encoding or scrambling it", strong=True)

    methods = [h.method for h in email.hidden_text]
    if "invisible characters" in methods:
        add("The email contains a message written in invisible Unicode characters", strong=True)
    elif methods:
        add("The email contains text hidden from the reader (newsletters also do this for a short preview line)")

    if any(WEB_PAGES.search(name) for name in names):
        add("An attachment is a web page, which is often used for fake sign-in forms")

    findings += find_impersonation(email, trusted or Trusted())

    verdicts = {e.verdict for e in enrichment}
    if "malicious" in verdicts:
        add("Threat intel lists an address, link or file in this email as malicious", strong=True)
    elif "suspicious" in verdicts:
        add("Threat intel lists an address, link or file in this email as suspicious")
    return findings


def _talks_to_ai(text):
    """Look for AI wording, also in disguised letters such as full-width ones or 1gn0re."""
    plain = to_latin(text)
    return any(AI_TEXT.search(version) for version in (text, plain, plain.translate(DIGITS)))


def _scrambled_ai_text(text):
    """Look for AI wording in Base64, in backwards text and in s p a c e d or d.o.t.t.e.d letters."""
    hidden = [text[::-1]]
    for blob in re.findall(r"[A-Za-z0-9+/]{24,}={0,2}", text)[:100]:
        try:
            hidden.append(base64.b64decode(blob + "=" * (-len(blob) % 4)).decode("utf-8"))
        except ValueError:
            pass  # not Base64 text
    spaced = re.findall(r"(?:(?<![^\W_])[^\W_][\W_]{1,3}){8,}[^\W_](?![^\W_])", text)
    return (any(AI_TEXT.search(part) for part in hidden)
            or any(AI_TEXT_COMPACT.search(re.sub(r"[\W_]", "", part)) for part in spaced))


def find_good_signs(email, findings, trusted=None):
    """List facts that speak for an email, to balance the warnings in the prompt.

    They never change the verdict here and never prove an email is safe: a hacked
    account passes every one. An attacker can arrange some of them, so there are
    none if the sender isn't verified, the email was attached to another one, or
    there is any strong finding.
    """
    if email.is_attached or email.auth.dmarc != "pass" or any(f.strong for f in findings):
        return []
    # An attacker's own domain passes too, so this must not sound like proof.
    signs = ["DMARC passed, so the sender's address is not forged (this doesn't show who owns the domain)"]
    if is_trusted(email.from_domain, trusted or Trusted()):
        signs.append("The sender's domain is on the user's trusted list")
    if email.urls and all(same_site(u.domain, email.from_domain) for u in email.urls):
        signs.append("Every link goes to the sender's own domain, so no link hides where it goes")
    return signs


def apply_rules(raw_verdict, findings):
    """Raise a benign verdict to suspicious if there is a strong finding. Never lower one."""
    if raw_verdict not in ORDER:  # needs manual review
        return raw_verdict
    floor = "suspicious" if any(f.strong for f in findings) else "benign"
    return max(raw_verdict, floor, key=ORDER.index)


def overall_verdict(verdicts, problems=()):
    """Return the worst verdict, so a harmless cover message can't hide an attack."""
    order = ["benign", MANUAL_REVIEW, "suspicious", "phishing"]
    return max([*verdicts, *([MANUAL_REVIEW] if problems else [])], key=order.index)
