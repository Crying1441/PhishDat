"""Optional VirusTotal lookup for attachment hashes. Used only with --live.

It sends nothing but SHA-256 hashes, in GET requests that read existing reports.
Domains, IPs and URLs are never sent: VirusTotal's documentation says that queried
domains and IPs "will be scanned and added to the VirusTotal dataset", which would
amount to submitting them. A hash reveals nothing about a file nobody has uploaded.
"""

import re

import requests

from .config import SetupError
from .models import Enrichment

FILE_REPORT = "https://www.virustotal.com/api/v3/files/"
MALICIOUS_AT = 3  # engines; one or two hits are often false alarms


class VirusTotalProvider:
    def __init__(self, api_key, session=None):
        if not api_key:
            raise SetupError("--live needs a VirusTotal key. Set VT_API_KEY in .env.")
        self.session = session or requests.Session()
        self.session.trust_env = False  # ignore proxy variables and saved logins
        self.session.headers["x-apikey"] = api_key

    def lookup(self, indicator):
        def result(verdict, detail):
            return Enrichment(indicator=indicator, verdict=verdict, detail=detail, source="virustotal")

        if indicator.type != "file":
            return result("unknown", "Not looked up: only file hashes are sent to VirusTotal")
        if not re.fullmatch(r"[0-9a-f]{64}", indicator.value):
            return result("unknown", "Not looked up: not a SHA-256 hash")

        try:
            reply = self.session.get(FILE_REPORT + indicator.value, timeout=20, allow_redirects=False)
        except requests.RequestException as error:
            return result("unknown", f"Lookup failed: {type(error).__name__}")
        if reply.status_code == 404:
            return result("unknown", "VirusTotal has no report for this file")
        if reply.status_code in (401, 403):
            raise SetupError("VirusTotal rejected the API key. Check VT_API_KEY.")
        if reply.status_code == 429:
            return result("unknown", "Lookup failed: VirusTotal quota reached")
        if reply.status_code != 200:
            return result("unknown", f"Lookup failed: HTTP {reply.status_code}")

        try:
            stats = reply.json()["data"]["attributes"]["last_analysis_stats"]
            malicious, suspicious = int(stats["malicious"]), int(stats["suspicious"])
            total = malicious + suspicious + int(stats["harmless"]) + int(stats["undetected"])
        except (ValueError, KeyError, TypeError):
            return result("unknown", "Lookup failed: unexpected answer")

        detail = f"{malicious} of {total} engines say malicious, {suspicious} say suspicious"
        if malicious >= MALICIOUS_AT:
            return result("malicious", detail)
        if malicious or suspicious:
            return result("suspicious", detail)
        return result("unknown", detail)  # no detections doesn't prove a file is safe
