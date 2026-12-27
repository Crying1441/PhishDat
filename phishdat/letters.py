"""See through disguised text: invisible characters, lookalike letters and fancy fonts.

Only used to compare text. What people and the LLM are shown is never changed,
apart from removing characters that nobody can see.
"""

import re
import unicodedata

# Characters that take up no space on screen, or show as an empty gap.
INVISIBLE = re.compile("[\u00ad\u034f\u115f\u1160\u180b-\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f"
                       "\u3164\ufe00-\ufe0f\ufeff\uffa0\U000e0100-\U000e01ef]")

# Cyrillic and Greek letters that look like Latin ones.
FOREIGN = dict(zip("авеёкмнорстухіјѕԁԛԝһӏαεικνορτυχ", "abeekmhopctyxijsdqwhlaeikvoptux", strict=True))
# Latin letters and small capitals that pass for ordinary ones, and a few Armenian letters.
VARIANTS = dict(zip("ɑıɡɩłøđħᴀʙᴄᴅᴇꜰɢʜɪᴊᴋʟᴍɴᴏᴘʀꜱᴛᴜᴠᴡʏᴢօոս", "aigilodhabcdefghijklmnoprstuvwyzonu", strict=True))
LOOKALIKES = str.maketrans(FOREIGN | VARIANTS)
DIGITS = str.maketrans("013457@$", "oieastas")


def to_latin(text):
    """Write text in plain small letters: no accents, fancy fonts or lookalikes."""
    text = unicodedata.normalize("NFKD", INVISIBLE.sub("", text).casefold())
    return "".join(c for c in text if not unicodedata.combining(c)).translate(LOOKALIKES)


def mixes_alphabets(text):
    """True if one word has both Latin letters and foreign letters that look Latin."""
    return any(any(c in FOREIGN for c in word) and re.search("[a-z]", word)
               for word in re.findall(r"\w+", text.casefold()))
