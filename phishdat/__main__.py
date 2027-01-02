"""Command line entry point.

    python -m phishdat triage email.eml
    python -m phishdat triage folder    (groups related reports into campaigns)
    python -m phishdat learn folder     (learns from good email who writes to you)
    python -m phishdat eval
    python -m phishdat compare
    python scripts/record_version.py    (updates PROGRESS.md)
    python -m phishdat web
"""

import argparse
import shutil
import sys
import time
from pathlib import Path

from . import evaluate, web
from .campaign import MAX_REPORTS, draft_replies, overview, triage_many
from .config import SetupError, load_cloud_settings, load_settings, load_virustotal_key
from .enrich import MockProvider
from .history import HISTORY_FILE, learn, load_history, read_folder, save_history
from .llm import CloudClient, LocalClient, MockClient
from .parser import EmailParseError
from .reply import reply_for
from .report import display, held_back_text, overall_lines, split_drafts, verdict_lines
from .impersonation import TRUSTED_FILE, load_trusted
from .rules import find_signals
from .triage import triage_file
from .verdict import MODES
from .virustotal import VirusTotalProvider

CLOUD_WARNING = ("WARNING: --llm cloud sends the email's content to Anthropic. It leaves this computer. "
                 "Do not use it for real email without authorization.")
LIVE_WARNING = ("NOTE: --live sends attachment hashes to VirusTotal. "
                "Its free API may not be used for most business work.")


def main():
    cli = argparse.ArgumentParser(prog="phishdat")
    commands = cli.add_subparsers(dest="command", required=True)
    triage = commands.add_parser("triage", help="analyze .eml files. Several are grouped into campaigns")
    triage.add_argument("files", nargs="+", help="one or more .eml files, or a folder of them")
    triage.add_argument("--test-kql", action="store_true",
                        help="print only the KQL, with fake rows for Azure Data Explorer")
    triage.add_argument("--show-held-back", action="store_true",
                        help="also print the block drafts that were held back. Use this once you have "
                             "confirmed that the email is phishing")
    triage.add_argument("--mode", choices=MODES, default="defended",
                        help="baseline has no prompt injection defenses, for comparison")

    learning = commands.add_parser("learn", help="learn from a folder of good email who normally writes to you")
    learning.add_argument("folder", help="a folder of .eml files. Folders inside it count too")

    evaluation = commands.add_parser("eval", help="score a model on the synthetic samples")
    evaluation.add_argument("--runs", type=int, default=3, help="times to judge each email")
    evaluation.add_argument("--quantization", help="if the server doesn't report it")
    evaluation.add_argument("--hardware", help='for example "RTX 4070 12 GB, 32 GB RAM"')
    evaluation.add_argument("--notes", default="", help="anything else to save with the results")

    evaluation.add_argument("--idle-vram", type=float,
                            help="GPU memory in use before the model was loaded, in GB, to work out "
                                 "how much the model uses")
    evaluation.add_argument("--idle-ram", type=float,
                            help="the same for system memory. Task Manager shows both numbers")
    evaluation.add_argument("--parameters", default="", help='if the server doesn\'t report it, for example "35B"')
    evaluation.add_argument("--file-size", type=float, default=0,
                            help="size of the model file in GB, if the server doesn't report it")
    what = evaluation.add_mutually_exclusive_group()
    what.add_argument("--raw-email", action="store_true",
                      help="send the email file as it is, to see what the model does without PhishDat")
    what.add_argument("--breakdown", action="store_true",
                      help="also run the steps in between, to show what each defense adds. "
                           "Takes twice as long")
    evaluation.add_argument("--no-trusted-list", action="store_true",
                            help="leave out trusted.example.json, which names most companies in the samples")
    which = evaluation.add_mutually_exclusive_group()
    which.add_argument("--heldout", action="store_true",
                       help="use the held-out emails. Only for final numbers, never for tuning")
    which.add_argument("--fresh", action="store_true",
                       help="use the harder emails in samples/fresh. scripts/fresh_samples.py makes new ones")
    which.add_argument("--history", action="store_true",
                       help="use the emails in samples/history, after learning from the earlier email next to them")
    evaluation.add_argument("--no-history", action="store_true", help="with --history: don't learn, for comparison")

    website = commands.add_parser("web", help="open a web page for triage, on this computer only")
    website.add_argument("--port", type=int, default=5000)

    for command in (triage, evaluation, website):
        command.add_argument("--llm", choices=["local", "mock", "cloud"], default="local",
                             help="local: LM Studio on this computer (default). mock: fake answers. "
                                  "cloud: Claude API, which sends email content off this computer")
        command.add_argument("--model", help="model name, instead of LLM_MODEL in .env")

    for command in (triage, website):
        command.add_argument("--live", action="store_true",
                             help="look up attachment hashes on VirusTotal instead of using mock data")

    comparison = commands.add_parser("compare", help="build a table from saved results")
    comparison.add_argument("files", nargs="*", help="results files (default: all in results/)")
    comparison.add_argument("--include-mock", action="store_true")
    args = cli.parse_args()

    sys.stdout.reconfigure(errors="backslashreplace")  # for consoles without Unicode
    try:
        {"triage": run_triage, "eval": run_eval, "compare": run_compare,
         "learn": run_learn, "web": run_web}[args.command](args)
    except SetupError as error:
        sys.exit(f"Setup problem: {error}")


class ProgressBar:
    """Keep one line up to date in a terminal. In a log file, add a line every 30 seconds."""

    def __init__(self):
        self.last = float("-inf")

    def __call__(self, line):
        if sys.stdout.isatty():
            width = shutil.get_terminal_size().columns - 1  # a wrapped line can't be overwritten
            print("\r" + line[:width].ljust(width), end="", flush=True)
        elif time.monotonic() - self.last >= 30:
            self.last = time.monotonic()
            print(line, flush=True)


def run_learn(args):
    if not Path(args.folder).is_dir():
        raise SetupError("that folder wasn't found.")
    trusted = load_trusted()
    good, bad, unreadable = read_folder(
        args.folder, lambda email: any(f.strong for f in find_signals(email, trusted=trusted)))
    if not good:
        raise SetupError("there is no .eml file in that folder to learn from. The saved history wasn't changed.")
    history = learn(good)
    save_history(history)
    known = sum(seen.is_known for seen in history.addresses.values())
    print(f"Learned from {len(good)} emails: {len(history.addresses)} senders, {known} of them known well enough to use."
          f"\nLeft out: {bad} with a strong warning sign, {unreadable} that can't be read."
          f"\nSaved to {HISTORY_FILE}, on this computer only. Running this again starts over.")


def run_eval(args):
    if args.runs < 1:
        raise SetupError("--runs must be at least 1.")
    if args.no_history and not args.history:
        raise SetupError("--no-history only works together with --history.")
    client = make_client(args)
    modes = (evaluate.RAW,) if args.raw_email else evaluate.ALL_MODES if args.breakdown else evaluate.MODES
    quantization = args.quantization or client.quantization or ask("Quantization")
    hardware = args.hardware or ask("Hardware (this is saved in the results file)")
    result = evaluate.run_evaluation(client, args.runs, quantization, hardware, args.notes, ProgressBar(),
                                     sample_set=next((s for s in ("heldout", "fresh", "history") if getattr(args, s)), "tuning"),
                                     idle_vram=args.idle_vram, idle_ram=args.idle_ram,
                                     parameters=args.parameters, size_gb=args.file_size,
                                     use_trusted=not args.no_trusted_list, modes=modes,
                                     use_history=not args.no_history)
    path = evaluate.save(result)
    print(f"\n{evaluate.summary(result)}\n\nSaved to {path}")
    if args.raw_email:
        print("Run the compare command to see this next to the same model with PhishDat.")


def run_compare(args):
    try:
        print(evaluate.compare(args.files or saved_runs(),
                               args.include_mock))
    except (OSError, ValueError) as error:
        raise SetupError(f"could not read the results: {type(error).__name__}") from None


def saved_runs():
    """The newest run of each model and settings.

    Once a model has a run of the current version, its runs of older versions are left
    out, even if they were made later. PROGRESS.md compares the versions.
    """
    current = {evaluate.fingerprint(name) for name in evaluate.SETS}
    runs = [(path, evaluate.load(path)) for path in sorted(evaluate.RESULTS.glob("*.json"))
            if path.name != "versions.json"]
    up_to_date = {run.model for _, run in runs if run.fingerprint in current}
    newest = {}
    for path, run in runs:
        if run.fingerprint in current or run.model not in up_to_date:
            newest[run.model, run.is_mock, run.settings.get("samples"),
                   run.settings.get("trusted_list"), run.settings.get("history")] = path
    return sorted(newest.values())


def run_web(args):
    web.run(make_client(args), make_provider(args), args.port, get_trusted(), load_history())


def ask(question):
    """Ask for something the server didn't report. Blank means "not entered"."""
    if not sys.stdin.isatty():
        return ""
    try:
        return input(f"{question}, or Enter to skip: ").strip()
    except EOFError:  # Windows can report a keyboard when there is none
        return ""


def find_files(paths):
    """List the files to check. For a folder, that is every .eml file directly in it."""
    found = [file for path in map(Path, paths)
             for file in (sorted(path.glob("*.eml")) if path.is_dir() else [path])]
    if not found:
        raise SetupError("no .eml files were found there.")
    if len(found) > MAX_REPORTS:
        raise SetupError(f"that is {len(found)} files. Check at most {MAX_REPORTS} at a time.")
    return found


def run_campaigns(args, paths):
    if args.test_kql:
        raise SetupError("--test-kql takes one file.")
    try:
        files = [(path.name, path.read_bytes()) for path in paths]
    except OSError as error:
        raise SetupError(f"a file can't be read: {display(str(error))}") from None
    reports, campaigns = triage_many(files, make_provider(args), make_client(args), args.mode, get_trusted(),
                                     progress=lambda text: print(text, file=sys.stderr), history=load_history())
    print(overview(reports, campaigns))
    for report in reports:
        for problem in [report.problem] if report.problem else report.result.problems:
            print(f"  - {display(report.name)}: {problem}")
    for number, campaign in enumerate(campaigns, start=1):
        kind = f"CAMPAIGN OF {len(campaign.members)} EMAILS" if len(campaign.members) > 1 else "SINGLE EMAIL"
        print(f"\n{'=' * 10} {number}. {kind} {'=' * 10}\n{campaign.ticket_note}")
        for note in campaign.notes:
            print(f"Note: {display(note)}")
        held_back = split_drafts(campaign.suggestions)[1]
        if held_back:
            print("\nHELD-BACK BLOCK DRAFTS")
            print_held_back(held_back, args.show_held_back)
        if campaign.queries:
            print("\nDEFENDER KQL (not run)")
        for query in campaign.queries:
            print(f"\n{query.kql}")
    for names, reply in draft_replies(reports, campaigns):
        print_reply(reply, names)


def run_triage(args):
    paths = find_files(args.files)
    if len(paths) > 1:
        run_campaigns(args, paths)
        return
    try:
        # The queries don't depend on the verdict, so --test-kql needs no LLM.
        client = MockClient() if args.test_kql else make_client(args)
        result = triage_file(paths[0], make_provider(args), client, args.mode, get_trusted(), load_history())
    except (EmailParseError, OSError) as error:
        sys.exit(f"Needs manual review: {error}")

    if args.test_kql:
        print("\n\n".join(q.test_kql for _, part in result.parts() for q in part.queries))
    else:
        print_result(result, args.show_held_back)


def get_trusted():
    trusted = load_trusted()
    if not trusted.domains:
        print(f"Note: no trusted domains are listed in {TRUSTED_FILE}, so lookalikes of companies "
              "you know can't be spotted. See trusted.example.json.", file=sys.stderr)
    return trusted


def make_provider(args):
    if not args.live:
        return MockProvider()
    provider = VirusTotalProvider(load_virustotal_key())
    print(LIVE_WARNING, file=sys.stderr)
    return provider


def make_client(args):
    if args.llm == "mock":
        return MockClient()
    cloud = args.llm == "cloud"
    settings = load_cloud_settings() if cloud else load_settings()
    if args.model:
        settings.model = args.model
    if cloud:
        print(CLOUD_WARNING, file=sys.stderr)
    client_type = CloudClient if cloud else LocalClient
    return client_type(settings, choose_model if sys.stdin.isatty() else None)


def choose_model(models):
    print("No model is set. Models on your server:")
    for number, name in enumerate(models, start=1):
        print(f"  {number}. {display(name)}")
    while True:
        try:
            answer = input("Number of the model to use: ").strip()
        except EOFError:
            raise SetupError("No model was chosen. Use --model or LLM_MODEL.") from None
        if answer.isdecimal() and 1 <= int(answer) <= len(models):
            return models[int(answer) - 1]


def print_result(result, show_held_back):
    for line in overall_lines(result):
        print(line)
    for title, part in result.parts():
        if title:
            print(f"\n{'=' * 10} {title.upper()} {'=' * 10}")
        print_part(part, show_held_back)
    print(f"\nTICKET NOTE\n{result.ticket_note}")
    print_reply(reply_for(result))


def print_reply(reply, names=()):
    print("\nREPLY TO THE REPORTER (draft, never sent)")
    if names:
        print(f"  For whoever sent: {display(', '.join(names))}")
    print(f"  {reply.check}\n\n{reply.text}")


def print_drafts(drafts):
    for item in drafts:
        print(f"  {item.entry_type}: {display(item.value)}  [{item.status}]")
        print(f"    Why:     {display(item.reason)}\n    Caution: {item.caution}"
              f"\n    Expires: {item.expires}")


def print_held_back(held_back, show):
    if show:
        print_drafts(held_back)
    elif held_back:
        print("  To see what was held back, add --show-held-back.")


def print_part(result, show_held_back):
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
        elif not link.url.lower().startswith("http"):
            show("Other link", f'"{link.text}" goes to {link.url}')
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
    ready, held_back = split_drafts(result.suggestions)
    print_drafts(ready)
    if held_back:
        print(f"  {held_back_text(held_back)}")
    print_held_back(held_back, show_held_back)

    if result.notes:
        print("\nNOTES")
        for note in result.notes:
            print(f"  - {display(note)}")

    print("\nDEFENDER KQL (not run)")
    for query in result.queries:
        print(f"\n{query.kql}")


if __name__ == "__main__":
    main()
