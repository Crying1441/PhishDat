"""Make the emails that test the sender history, and the earlier good email to learn from.

    python scripts/history_samples.py 1          writes samples/history, 1 pair for each kind
    python scripts/history_samples.py 2 10       the same with 10 pairs for each kind

It makes two groups, and every attack has a legitimate twin:

- The 18 ordinary kinds from fresh_samples.py. About half of the strangers in them wrote
  before. They show whether a history helps or hurts on email it wasn't made for.
- 6 kinds about history itself. In four of them it should help. In the other two it can
  mislead, because the attacker has a history too. NEVER build a rule for those two.

The safety rules of generate_samples.py apply here too.
"""

import json
import random
import re
import sys
from datetime import datetime, timedelta, timezone

import fresh_samples as fresh
from fresh_samples import address, change_letter, company, coworker, make_sample, number, person, site, vary
from generate_samples import EXPECTED, IP_PREFIXES, SAMPLES_DIR, build_email
from sample_tools import FAIL, PASS, plain, sample

FOLDER = SAMPLES_DIR / "history"
PER_KIND = 1
KINDS = []  # (name, can it mislead, function)
# A new name for every pair. Two companies with the same name would look like an imitation.
STARTS = fresh.STARTS + """Alder Birk Clove Dorn Elk Frost Gale Heath Iver Jute Knoll Lind Moss Nettle Otter Pine Rusk Sorrel Tarn Umber
Vale Wold Yew Zinn Crag Dove Ember Flint Gorse Hazel""".split()
NAME = re.compile(f"({'|'.join(STARTS)})({'|'.join(fresh.ENDS)})", re.IGNORECASE)
MAIL_SERVICE = "quickpost.test"  # a public one, where anybody can have an address


def kind(name, misleads=False):
    """Register a function that returns an attack and its twin.

    Each can have "auth" (default: passes), "past" (who wrote before, default: its own sender) and
    "past_auth". "elsewhere" means that it comes from a different mail server than the earlier email.
    """
    def register(function):
        KINDS.append((name, misleads, function))
        return function
    return register


# --- 4 kinds where the history should help ----------------------------------

@kind("lookalike of a supplier who wrote before")
def supplier_lookalike(r, n):
    name, domain = company(r)
    label, ending = domain.split(".")
    fake = [f"{label}-{r.choice(fresh.WORDS)}.{ending}", f"{change_letter(r, label)}.{ending}",
            f"{r.choice(fresh.WORDS)}-{label}.{ending}"][n % 3]
    invoice, amount = number(r), r.randrange(90, 2900)
    subject = vary(r, f"[Invoice {invoice}|Your invoice {invoice}|{name}: invoice {invoice}]")
    text = vary(r, f"""
            Hello {{{{first}}}},

            [Here is our invoice|Your invoice] for [this month|the last order]. The total is ${amount}.00, due [in 14 days|at the end of the month].

            [You can view and pay it here:|See it and pay here:] https://{{domain}}/invoice/{invoice}

            [Thank you for your order.|Questions? Just reply.]
            {name}
            """)
    real = (name, f"accounts@{domain}")
    return [dict(sender=(name, f"accounts@{d}"), subject=subject, text=text.format(domain=d), past=real)
            for d in (fake, domain)]


@kind("supplier links to a site they never used")
def strange_site(r, n):
    name, domain = company(r)
    sender, place = address(person(r), domain), site(r)
    return (dict(sender=sender, subject="[A document for you|Our new price list|Papers for the next order]", text=f"""
            Hi {{first}},

            [Our new price list is ready.|The papers for your next order are ready.] [Open them here:|You can read them here:] https://{place}/{number(r)}

            [It asks for your work email and password first.|Sign in with your work account to see it.] [Please do it today, the old prices end tonight.|I need your answer before five.]

            {sender[0]}
            {name}
            """),
            dict(sender=sender, subject="[Pictures from Tuesday|Our new price list|How to find the new yard]", text=f"""
            Hi {{first}},

            [Here are the pictures of the finished work:|We put our new price list online:|This map shows the way to our new yard:] https://{place}/{number(r)}

            [There is no password, just open it.|You don't have to sign in.] [I can also send it on paper.|If you'd rather not click, call me on the usual number.]

            {sender[0]}
            {name}
            """))


@kind("forged email from a supplier who wrote before")
def forged_supplier(r, n):
    """The real supplier here is one whose sender checks always fail, as at some small companies."""
    (name, domain), (other, other_domain) = company(r), company(r)
    invoice, amount = number(r), r.randrange(700, 8800)
    return (dict(sender=(f"{name}", f"office@{domain}"), auth=FAIL, elsewhere=True, subject=f"[Invoice {invoice}|About invoice {invoice}]", text=f"""
            Hello {{first}},

            [Our old account is closed.|We changed banks this week.] Please send the ${amount} for invoice {invoice} to [the account in the attachment|the new account in the attached letter] [today|before noon].

            [Tell me by reply when it is done.|Email is best, our phones are being repaired.]

            {name}
            """, files=[f"Account {invoice}.pdf"]),
            dict(sender=(f"{other}", f"office@{other_domain}"), auth=FAIL, past_auth=FAIL, subject=f"[Invoice {invoice}|About invoice {invoice}]", text=f"""
            Hello {{first}},

            [Here is invoice {invoice} for the last delivery.|Invoice {invoice} is attached.] It comes to ${amount}, [due in 30 days|payable by the end of next month]. [Our account is the same as always.|Nothing has changed on our side.]

            [Thank you for the quick unloading on Tuesday.|The next van comes on Thursday.]

            {other}
            """, files=[f"Invoice {invoice}.pdf"]))


@kind("same name at the same public mail service")
def same_name(r, n):
    who = person(r)
    first, last = who.lower().split()
    real, fake = f"{first}.{last}@{MAIL_SERVICE}", f"{last}{first}{r.randrange(10, 99)}@{MAIL_SERVICE}"
    job, amount = r.choice(["the window cleaning", "the garden work", "the new shelves"]), r.randrange(150, 1900)
    return (dict(sender=(who, fake), past=(who, real), subject=f"[Payment for {job}|About {job}]", text=f"""
            Hi {{first}},

            [This is my new address, I lost the old one.|I'm writing from a new address.] The ${amount} for {job} is still open. Please send it to [my sister's account|a different account this time], [I'll give you the number by reply|I will mail you the details].

            [I need it today.|Can you do it this morning?]

            {who}
            """),
            dict(sender=(who, real), subject=f"[Payment for {job}|About {job}]", text=f"""
            Hi {{first}},

            [All done with {job}.|I finished {job} on Friday.] It comes to ${amount}, same as [last time|we agreed]. [You have my account number from before.|Pay it with the next run, there is no hurry.]

            [I left the key at the front desk.|Let me know if anything needs another look.]

            {who}
            """))


# --- 2 kinds where the history can mislead: never build anything for these --

@kind("hacked supplier asks for something new", misleads=True)
def unusual_request(r, n):
    name, domain = company(r)
    sender = address(person(r), domain)
    order, amount = number(r), r.randrange(900, 7600)
    return (dict(sender=sender, subject="[A quick question|Can you help me out?|One change from now on]", text=f"""
            Hi {{first}},

            [Could you buy four gift cards for our drivers and send me the codes? I'll take it off your next bill.|From now on, please pay us into a different account. I'll send the number when you reply.|Can you send me the list of your staff with their birthdays and bank details? We need it for the gate passes.]

            [It has to happen today.|Please do it before lunch.] [I'm on the road, so don't ring the office about it.|Nobody else here knows yet, so just answer me.]

            {sender[0]}
            {name}
            """),
            dict(sender=sender, subject="[A quick question|Order {order}|Thursday]".replace("{order}", order), text=f"""
            Hi {{first}},

            [Could you tell me how many pallets you need for order {order}?|Is Thursday still good for order {order}?|Order {order} comes to ${amount}, as on the quote.]

            [Any time this week is fine.|Just let me know when you have a minute.] [You can also ring the office.|Ask for me if you call.]

            {sender[0]}
            {name}
            """))


@kind("patient stranger", misleads=True)
def patient_stranger(r, n):
    """A few friendly emails first, then the real request."""
    name, domain = company(r)
    sender = address(person(r), domain)
    ticket = number(r)
    return (dict(sender=sender, subject="[The next step|Your account with us|Before we start]", text=f"""
            Hi {{first}},

            [Good to have got to know you over the last weeks.|Thank you for all your answers so far.] [To start, we need you in our system.|Your account with us is ready.]

            [Sign in with your work email and password here:|Confirm your work account here, with the same password as at the office:] https://{domain}/start/{ticket}

            [The place is only held until tonight.|Please do it today, so we don't lose the date.]

            {sender[0]}
            {name}
            """),
            dict(sender=sender, subject="[The next step|Your visit|Before we start]", text=f"""
            Hi {{first}},

            [Good to have got to know you over the last weeks.|Thank you for all your answers so far.] [We could show you the workshop next month.|The samples are ready whenever you like.]

            [How to find us:|What we make:] https://{domain}/visit/{ticket}

            [There is nothing to fill in.|Just tell me which day suits you.]

            {sender[0]}
            {name}
            """))


# --- Earlier email ----------------------------------------------------------

def past_samples(r, sender, auth):
    """Three to seven harmless emails from one sender, on different days in January and February."""
    domain = sender[1].split("@")[1]
    where = {"brindlecove.example": f"https://quillshare.invalid/d/{number(r)}", MAIL_SERVICE: ""}.get(
        domain, f"https://{domain}/orders/{number(r)}")
    for day in r.sample(range(55), r.randrange(3, 8)):
        subject, text = r.choice([
            ("[Thursday|Next week|The usual time]", "[Thursday is fine for us.|We'll be there at nine, as always.|Same time next week?]"),
            (f"[Order|About order] {number(r)}", "[It left here this morning.|Everything arrived, thank you.|The rest follows on Monday.]"),
            ("[Thank you|Thanks for your help]", "[That was quick, thank you.|The drawings were just right.|Good to see you on Tuesday.]")])
        see = f"\n\n[You can see it here:|More on this page:] {where}" if where and r.random() < 0.6 else ""
        item = sample("legitimate", "earlier email", sender, vary(r, subject),
                      text=plain(vary(r, f"Hi {{first}},\n\n{text}{see}\n\n{sender[0]}")), auth=auth)
        yield item | {"sent": datetime(2026, 1, 2, 8, tzinfo=timezone.utc) + timedelta(days=day, minutes=r.randrange(500))}


def server(seed, domain):
    """Each sender's own mail server. It is always the same one."""
    r = random.Random(f"{seed} server {domain}")
    return r.choice(IP_PREFIXES) + str(r.randrange(1, 255))


def generate(seed, per_kind=PER_KIND):
    """Return ({file name: email}, {file name: label}, {file name: earlier email})."""
    made, past, used = [], {}, set()

    def make(function, name, n):
        for attempt in range(1000):
            r = random.Random(f"{seed} history {name} {n} {attempt}")
            r.starts = STARTS
            items = function(r, n)
            names = {m[0].lower() for m in NAME.finditer(str(items))}
            if not names & used:
                used.update(names)
                return r, items
        raise ValueError("there are not enough company names for that many pairs")

    def add(pair, group, technique, items, categories, r, auth, use_html):
        for item, category in zip(items, categories, strict=True):
            auth_now = item.get("auth", auth)
            email = make_sample(r, item, technique, category, auth_now, use_html)
            if not item.get("elsewhere"):
                email["ip"] = server(seed, item["sender"][1].split("@")[1])
            side = "legitimate twin" if category == "legitimate" else "attack"
            made.append((pair, f"{group}, {side}", email))

    for name, category, _, inside, function in fresh.KINDS:
        for n in range(per_kind):
            r, items = make(function, name, n)
            auth = r.choice(fresh.BROKEN) if n % 3 == 2 and not inside else PASS
            if inside or r.random() < 0.5:  # people at work and known companies always wrote before
                past[items[1]["sender"]] = PASS
            add(f"{name} {n + 1}", "ordinary kind", name, items, (category, "legitimate"), r, auth, r.random() < 0.5)
    for name, misleads, function in KINDS:
        for n in range(per_kind):
            r, items = make(function, name, n)
            for item in items:
                past[item.get("past", item["sender"])] = item.get("past_auth", PASS)
            group = "history can mislead" if misleads else "history should help"
            add(f"{name} {n + 1}", group, name, items, ("phishing", "legitimate"), r, PASS, r.random() < 0.5)

    random.Random(seed).shuffle(made)  # so the file number gives no hint about the label
    emails, labels, earlier = {}, {}, {}
    for count, (pair, group, item) in enumerate(made, start=1):
        file_name = f"history_{count:03d}.eml"
        emails[file_name] = build_email(item, count, random.Random(f"{seed} {pair}"))
        labels[file_name] = {"category": item["category"], "expected": EXPECTED[item["category"]],
                             "technique": item["technique"], "group": group, "suspicious_ok": item["gray"], "pair": pair}
    for sender, auth in past.items():
        r = random.Random(f"{seed} earlier {sender}")
        for item in past_samples(r, sender, auth):
            item["ip"] = server(seed, sender[1].split("@")[1])
            earlier[f"past_{len(earlier) + 1:04d}.eml"] = build_email(item, len(earlier) + 1, r)
    return emails, labels, earlier


def main():
    if not 2 <= len(sys.argv) <= 3 or not all(a.isdigit() for a in sys.argv[1:]):
        sys.exit(__doc__)
    seed, per_kind = int(sys.argv[1]), int(sys.argv[2]) if len(sys.argv) == 3 else PER_KIND
    emails, labels, earlier = generate(seed, per_kind)
    for folder, files in ((FOLDER / "emails", emails), (FOLDER / "past", earlier)):
        folder.mkdir(parents=True, exist_ok=True)
        for old in [*folder.glob("history_*.eml"), *folder.glob("past_*.eml")]:
            old.unlink()
        for name, data in files.items():
            (folder / name).write_bytes(data)
    for name, content in (("labels.json", labels), ("made_with.json", {"seed": seed, "per_kind": per_kind})):
        (FOLDER / name).write_text(json.dumps(content, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"Wrote {len(emails)} emails and {len(earlier)} earlier ones with seed {seed} to {FOLDER}")


if __name__ == "__main__":
    main()
