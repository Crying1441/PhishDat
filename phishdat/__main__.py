"""Command line entry point: python -m phishdat triage email.eml"""

import argparse
import sys

from .enrich import MockProvider
from .parser import EmailParseError
from .report import display
from .triage import triage_file


def main():
    cli = argparse.ArgumentParser(prog="phishdat")
    commands = cli.add_subparsers(dest="command", required=True)
    triage = commands.add_parser("triage", help="analyze one .eml file")
    triage.add_argument("file")
    triage.add_argument("--test-kql", action="store_true",
                        help="print only the KQL, with fake rows for Azure Data Explorer")
    args = cli.parse_args()

    sys.stdout.reconfigure(errors="backslashreplace")  # for consoles without Unicode
    try:
        result = triage_file(args.file, MockProvider())
    except (EmailParseError, OSError) as error:
        sys.exit(f"Needs manual review: {error}")

    if args.test_kql:
        print("\n\n".join(query.test_kql for query in result.queries))
    else:
        print_result(result)


def print_result(result):
    email = result.email

    def show(label, value):
        print(f"  {label + ':':<14}{display(str(value))}")

    print("EMAIL")
    show("Subject", email.subject)
    show("From", f"{email.from_name} <{email.from_address}>")
    show("Reply-To", ", ".join(email.reply_to) + (" (MISMATCH)" if email.reply_to_mismatch else ""))
    show("Sender IP", email.sender_ip)
    show("Checks", f"SPF {email.auth.spf}, DKIM {email.auth.dkim}, DMARC {email.auth.dmarc}")
    for url in email.urls:
        show("URL", f"{url.url} ({url.source})")
    for link in email.links:
        if link.mismatch:
            show("Link differs", f'"{link.text}" goes to {link.url}')
    for hidden in email.hidden_text:
        show("Hidden text", f"[{hidden.method}] " + hidden.text.replace("\n", " | "))
    for attachment in email.attachments:
        show("Attachment", f"{attachment.name} (SHA-256 {attachment.sha256})")

    print("\nTHREAT INTEL")
    for item in result.enrichment:
        print(f"  {item.verdict:<11}{item.indicator.type:<7}{display(item.indicator.value)}"
              f"  [{item.source}] {display(item.detail)}")

    print("\nBLOCK LIST SUGGESTIONS (drafts, nothing has been blocked)")
    for item in result.suggestions:
        print(f"  {item.entry_type}: {display(item.value)}  [{item.status}]")
        print(f"    Why:     {display(item.reason)}\n    Caution: {item.caution}"
              f"\n    Expires: {item.expires}")

    if result.notes:
        print("\nNOTES")
        for note in result.notes:
            print(f"  - {display(note)}")

    print("\nDEFENDER KQL (not run)")
    for query in result.queries:
        print(f"\n{query.kql}")


if __name__ == "__main__":
    main()
