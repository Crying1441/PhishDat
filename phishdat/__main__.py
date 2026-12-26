"""Command line entry point: python -m phishdat triage email.eml"""

import argparse
import sys

from .config import SetupError, load_settings
from .enrich import MockProvider
from .llm import LocalClient, MockClient
from .parser import EmailParseError
from .report import display, verdict_lines
from .triage import triage_file
from .verdict import MODES


def main():
    cli = argparse.ArgumentParser(prog="phishdat")
    commands = cli.add_subparsers(dest="command", required=True)
    triage = commands.add_parser("triage", help="analyze one .eml file")
    triage.add_argument("file")
    triage.add_argument("--test-kql", action="store_true",
                        help="print only the KQL, with fake rows for Azure Data Explorer")
    triage.add_argument("--llm", choices=["local", "mock"], default="local",
                        help="local: LM Studio on this computer (default). mock: fake answers")
    triage.add_argument("--model", help="model name, instead of LLM_MODEL in .env")
    triage.add_argument("--mode", choices=MODES, default="defended",
                        help="baseline has no prompt injection defenses, for comparison")
    args = cli.parse_args()

    sys.stdout.reconfigure(errors="backslashreplace")  # for consoles without Unicode
    try:
        # The queries don't depend on the verdict, so --test-kql needs no LLM.
        client = MockClient() if args.test_kql else make_client(args)
        result = triage_file(args.file, MockProvider(), client, args.mode)
    except SetupError as error:
        sys.exit(f"Setup problem: {error}")
    except (EmailParseError, OSError) as error:
        sys.exit(f"Needs manual review: {error}")

    if args.test_kql:
        print("\n\n".join(query.test_kql for query in result.queries))
    else:
        print_result(result)


def make_client(args):
    if args.llm == "mock":
        return MockClient()
    settings = load_settings()
    if args.model:
        settings.model = args.model
    return LocalClient(settings, choose_model if sys.stdin.isatty() else None)


def choose_model(models):
    print("No model is set. Models on your server:")
    for number, name in enumerate(models, start=1):
        print(f"  {number}. {display(name)}")
    while True:
        answer = input("Number of the model to use: ").strip()
        if answer.isdecimal() and 1 <= int(answer) <= len(models):
            return models[int(answer) - 1]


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

    print("\nVERDICT")
    for line in verdict_lines(result.verdict):
        print(f"  {line}")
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

    print(f"\nTICKET NOTE\n{result.ticket_note}")

    print("\nDEFENDER KQL (not run)")
    for query in result.queries:
        print(f"\n{query.kql}")


if __name__ == "__main__":
    main()
