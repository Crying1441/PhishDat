"""Command line entry point: python -m phishdat triage email.eml"""

import argparse
import json
import re
import sys

from .parser import EmailParseError, parse_file


def main():
    cli = argparse.ArgumentParser(prog="phishdat")
    commands = cli.add_subparsers(dest="command", required=True)
    triage = commands.add_parser("triage", help="analyze one .eml file")
    triage.add_argument("file")
    args = cli.parse_args()

    try:
        email = parse_file(args.file)
    except (EmailParseError, OSError) as error:
        sys.exit(f"Needs manual review: {error}")

    # ASCII-only JSON keeps control characters in an email out of the terminal.
    # "hxxp" keeps the terminal from making the URLs clickable.
    text = json.dumps(email.model_dump(), indent=2)
    print(re.sub(r"http(s?)://", r"hxxp\1://", text, flags=re.IGNORECASE))


if __name__ == "__main__":
    main()
