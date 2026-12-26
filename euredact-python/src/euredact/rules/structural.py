"""Structural detectors for DOB in JSON and delimited data.

These detect dates based on field names / column headers rather than
surrounding prose keywords. A JSON key like "date_naissance" or a CSV
header like "geboortedatum" is an unambiguous signal that the associated
value is a date of birth.
"""

from __future__ import annotations

import re

from euredact.rules.validators import VALIDATORS
from euredact.types import Detection, DetectionSource, EntityType

# Date patterns (DD/MM/YYYY, DD-MM-YYYY, DD.MM.YYYY, YYYY-MM-DD)
_DATE_RE = re.compile(
    r"(?:0[1-9]|[12]\d|3[01])[/.\-](?:0[1-9]|1[0-2])[/.\-](?:19|20)\d{2}"
    r"|(?:19|20)\d{2}[/.\-](?:0[1-9]|1[0-2])[/.\-](?:0[1-9]|[12]\d|3[01])"
)

# Keywords that indicate a date-of-birth field (lowercased for matching)
_DOB_FIELD_NAMES = [
    "geboortedatum", "date_naissance", "date de naissance", "geburtsdatum",
    "dob", "birth_date", "birthdate", "date_of_birth",
    "fecha_nacimiento", "data_nascita", "born",
    "naissance", "geboren",
]

# ── JSON detector ──────────────────────────────────────────────────────

# Matches: "key": "value" or "key":"value" where key contains a DOB keyword
# Captures: (full match start, value start, value end)
_JSON_KV = re.compile(
    r'"([^"]+?)"\s*:\s*"([^"]*?)"'
)


def detect_json_dob(text: str) -> list[Detection]:
    """Detect DOB values in JSON structures by inspecting field names."""
    detections: list[Detection] = []
    for m in _JSON_KV.finditer(text):
        key = m.group(1).lower().strip()
        value = m.group(2)
        # Check if the key is a DOB field
        if not any(kw in key for kw in _DOB_FIELD_NAMES):
            continue
        # Check if the value is a date
        dm = _DATE_RE.search(value)
        if dm:
            # Calculate absolute offset of the date within the original text
            val_start = m.start(2)
            abs_start = val_start + dm.start()
            abs_end = val_start + dm.end()
            detections.append(Detection(
                entity_type=EntityType.DOB,
                start=abs_start,
                end=abs_end,
                text=text[abs_start:abs_end],
                source=DetectionSource.RULES,
                country=None,
                confidence="high",
                rule="Date of birth in a JSON field named for it",
            ))
    return detections


# ── CSV / delimited detector ──────────────────────────────────────────

def detect_csv_dob(text: str) -> list[Detection]:
    """Detect DOB values in delimited data by inspecting header row.

    Supports comma, semicolon, pipe, and tab as delimiters.
    The first line must contain recognisable column names.
    """
    detections: list[Detection] = []

    # Split into lines; need at least a header + one data row
    lines = text.split("\n")
    if len(lines) < 2:
        return detections

    header_line = lines[0]

    # Detect delimiter
    delimiter = _detect_delimiter(header_line)
    if delimiter is None:
        return detections

    headers = [h.strip().lower() for h in header_line.split(delimiter)]
    if len(headers) < 2:
        return detections

    # Find which column indices are DOB fields
    dob_columns: list[int] = []
    for i, h in enumerate(headers):
        if any(kw in h for kw in _DOB_FIELD_NAMES):
            dob_columns.append(i)

    if not dob_columns:
        return detections

    # Track cumulative offset through the text (to compute absolute positions)
    offset = len(lines[0]) + 1  # +1 for the \n

    for line in lines[1:]:
        if not line.strip():
            offset += len(line) + 1
            continue

        fields = line.split(delimiter)

        for col_idx in dob_columns:
            if col_idx >= len(fields):
                continue

            field = fields[col_idx]
            dm = _DATE_RE.search(field)
            if dm:
                # Calculate field offset within the line
                field_offset = 0
                for fi in range(col_idx):
                    field_offset += len(fields[fi]) + len(delimiter)

                abs_start = offset + field_offset + dm.start()
                abs_end = offset + field_offset + dm.end()
                detections.append(Detection(
                    entity_type=EntityType.DOB,
                    start=abs_start,
                    end=abs_end,
                    text=text[abs_start:abs_end],
                    source=DetectionSource.RULES,
                    country=None,
                    confidence="high",
                    rule="Date of birth in a column headed for it",
                ))

        offset += len(line) + 1

    return detections


def _detect_delimiter(header: str) -> str | None:
    """Detect the delimiter used in a header line."""
    # Count candidate delimiters
    for delim in ["|", ";", "\t", ","]:
        if header.count(delim) >= 2:
            return delim
    return None


# ── CPR joined by an underscore ────────────────────────────────────────

#: A Danish CPR number glued to a file name or column by "_":
#: "personoplysningsblanket_1202794846.pdf" (rules-engine#195). "_" is a word
#: character, so the CPR pattern's \b refused it. Writing the boundary as a
#: lookaround in the pattern instead made Python's [fast] scan 50% slower on
#: short records: RE2 cannot run it, and the prefilter fell back to a
#: superset that fired on any long digit run. Searched here instead, from the
#: literal "_", and only in a text that has one.
_UNDERSCORED_CPR = re.compile(
    r"_((?:0[1-9]|[12]\d|3[01])(?:0[1-9]|1[0-2])\d{6})(?![0-9A-Za-z])"
)


def detect_underscored_cpr(text: str) -> list[Detection]:
    """A date-valid CPR number right after an underscore."""
    if "_" not in text:
        return []
    return [
        Detection(
            entity_type=EntityType.NATIONAL_ID,
            start=m.start(1),
            end=m.end(1),
            text=m.group(1),
            source=DetectionSource.RULES,
            country="DK",
            confidence="high",
            rule="Danish CPR number after an underscore",
        )
        for m in _UNDERSCORED_CPR.finditer(text)
    ]


# ── Partial VIN and card numbers behind their label ────────────────────

#: The words that introduce the visible end of a VIN or a card number:
#: "ending", "(last six)", "se terminant par", "endend auf", ... A connector
#: alone is not evidence; the label before it is (see _partial_type).
_PARTIAL_CONNECTOR = (
    r"end(?:ing|s)(?:[^\S\n]+(?:in|with))?"
    r"|\(?[^\S\n]*(?:the[^\S\n]+)?(?:last|final)[^\S\n]+(?:four|five|six|seven|eight|[4-8])"
    r"(?:[^\S\n]+(?:digits?|characters?|chars?))?[^\S\n]*\)?"
    r"|endend(?:[^\S\n]+(?:auf|mit))?|endet[^\S\n]+(?:auf|mit)|endziffern?"
    r"|letzte[n]?[^\S\n]+(?:vier|fünf|sechs|acht|[4-8])[^\S\n]+(?:stellen|ziffern|zeichen)"
    r"|se[^\S\n]+terminant[^\S\n]+par|finissant[^\S\n]+par"
    r"|(?:les[^\S\n]+)?(?:quatre|cinq|six|huit|[4-8])[^\S\n]+derniers[^\S\n]+(?:chiffres|caractères)"
    r"|eindigend[^\S\n]+op|eindigt[^\S\n]+op"
    r"|(?:de[^\S\n]+)?laatste[^\S\n]+(?:vier|vijf|zes|acht|[4-8])[^\S\n]+(?:cijfers|tekens)"
    r"|che[^\S\n]+termina[^\S\n]+(?:con|in)|terminante[^\S\n]+(?:con|in)"
    r"|(?:le[^\S\n]+)?ultime[^\S\n]+(?:quattro|cinque|sei|otto|[4-8])[^\S\n]+(?:cifre|caratteri)"
    r"|(?:que[^\S\n]+)?terminad[ao][^\S\n]+e[nm]|que[^\S\n]+termina[^\S\n]+e[nm]"
    r"|(?:los[^\S\n]+|os[^\S\n]+)?últimos[^\S\n]+(?:cuatro|quatro|cinco|seis|ocho|oito|[4-8])"
    r"[^\S\n]+(?:dígitos|cifras|caracteres)"
    r"|kończąc[a-ząćęłńóśźż]*[^\S\n]+się[^\S\n]+na"
    r"|(?:der|som)[^\S\n]+(?:ender|slutter|slutar)[^\S\n]+på"
)
#: Masking characters printed in place of the hidden digits: "xxxx-xxxx-",
#: "**** ", "…". A run of "*" or "•" is taken whole: split between the
#: repetitions in every possible way, 150 of them with no digits after took
#: 13 s (rules-engine#307).
_PARTIAL_MASK = r"(?:(?:[*•]{3,}(?![*•])|[xX]{4}|…)[ \-]?){1,4}"
_PARTIAL_AFTER_CONNECTOR = re.compile(
    r"(?<![A-Za-zÀ-ÿ])(?:" + _PARTIAL_CONNECTOR + r")[^\S\n]*:?[^\S\n]*(?:\*\*)?"
    r"(" + _PARTIAL_MASK + r")?([0-9A-Za-z]{0,4}[0-9]{4})(?![0-9A-Za-z])",
    re.IGNORECASE,
)
#: The last word of each connector. A four-digit run is checked against the
#: connector pattern only when the word before it is one of these: running that
#: pattern over the whole text cost 15% of the scan of a prose document.
_CONNECTOR_LAST_WORDS = frozenset((
    "ending ends in with four five six seven eight 4 5 6 7 8 digit digits"
    " character characters char chars endend auf mit endziffer endziffern stellen"
    " ziffern zeichen par chiffres caractères op cijfers tekens con cifre"
    " caratteri en em dígitos cifras caracteres na på"
).split())
# Spelled out: sre skips ahead to a literal set, but not to a repeated one.
_FOUR_DIGITS = re.compile(r"[0-9][0-9][0-9][0-9](?![0-9])")
#: Never starting inside a run of mask characters, which the run's own start
#: has already tried.
_PARTIAL_AFTER_MASK = re.compile(
    r"(?<![*•](?=[*•]))(" + _PARTIAL_MASK + r")([0-9]{4})(?![0-9])")
#: A VIN label (group 1) or a card label (group 2) before the connector or
#: the mask.
_PARTIAL_LABEL = re.compile(
    r"(?<![0-9A-Za-zÀ-ÿ])(?:(vin|fin|ch[aâ]ss?is[a-zà-ÿ]*|fahrgestell[a-z.\-]*"
    r"|fahrzeug-?identifizierungsnummer|telaio|bastidor)"
    r"|([a-zà-ÿ]*(?:card|carte|karte|kaart|carta|tarjeta|cartão|karta|kort)"
    r"(?:s|n)?(?:nummer|number|nr|no)?"
    r"|visa|mastercard|maestro|amex|american[^\S\n]+express|discover|cb|pinpas|bankpas"
    r"|pan))(?![A-Za-zÀ-ÿ])",
    re.IGNORECASE,
)
#: A gap word that turns "card ... ending 2025" into a date.
_PARTIAL_GAP_STOP = re.compile(
    r"(?<![A-Za-zÀ-ÿ])(?:period|year|month|quarter|week|jahr|monat|quartal|année"
    r"|mois|trimestre|periode|période|exercice|anno|mese|año|mes|ano)",
    re.IGNORECASE,
)
#: A fully masked card number, "**** **** **** 4417", "xxxx-xxxx-xxxx-1192",
#: or one that shows its issuer digits too, "4539 22•• •••• 8804",
#: "6759 ****** 4412". The shape is the evidence; no label is needed.
_MASKED_PAN = re.compile(
    r"(?:"
    r"(?:[*•]{4}|[xX]{4})[ \-]{0,2}(?:[*•]{4}|[xX]{4})[ \-]{0,2}"
    r"(?:[*•]{4}|[xX]{4})[ \-]{0,2}"
    r"|[0-9]{4}[ \-]{1,2}(?:[0-9]{2}[*•xX]{2}|[*•xX]{4,6})"
    r"(?:[ \-]{1,2}[*•xX]{4})?[ \-]{1,2}"
    r")[0-9]{4}(?![0-9])"
)
_VIN_PARTIAL = re.compile(r"[A-HJ-NPR-Z0-9]{0,4}[0-9]{4}")
#: What a masked IBAN or a longer masked number shows before the part that
#: looks like a card: "NL91 XXXX XXXX XXXX 4300", "PL71 **** **** **** ****".
_MASKED_HEAD = re.compile(r"(?:[A-Z]{2}[0-9]{2}|[*•xX])[ \-]{0,2}\Z")


def _label_before(text: str, at: int) -> tuple[EntityType, str] | None:
    """The VIN or card label nearest before *at*, and the gap after it.

    The label is on the same line, at most 60 characters back, with no date
    word in the gap. "VIN", "FIN" and "PAN" count only in capitals: "vin" is
    French for wine, "fin" is "end" in three languages, "pan" is a pan.
    """
    window = text[max(text.rfind("\n", 0, at) + 1, at - 60):at]
    m = None
    for m in _PARTIAL_LABEL.finditer(window):
        pass
    if m is None:
        return None
    gap = window[m.end():]
    if _PARTIAL_GAP_STOP.search(gap):
        return None
    label = m.group(1) or m.group(2)
    if label.lower() in ("vin", "fin", "pan", "cb") and not label.isupper():
        return None
    # "CB" (Carte Bleue) is a word of its own, not two letters of a MAC address.
    if label == "CB" and not (gap[:1] == " "
                              and window[m.start() - 1:m.start()] in " \t(:"):
        return None
    return (EntityType.VIN if m.group(1) else EntityType.CREDIT_CARD), gap


def _partial_type(text: str, at: int, value: str) -> EntityType | None:
    """The type a partial value takes from the label before *at*, if any.

    At most 30 (VIN) or 45 (card) characters between label and connector.
    """
    found = _label_before(text, at)
    if found is None:
        return None
    entity_type, gap = found
    if entity_type is EntityType.VIN:
        if len(gap) > 30 or not _VIN_PARTIAL.fullmatch(value):
            return None
        return EntityType.VIN
    if len(gap) > 45 or not value.isdigit() or len(value) != 4:
        return None
    return EntityType.CREDIT_CARD


def _mask_starts_here(text: str, at: int) -> bool:
    """A mask at *at* is not the inside of a word, a number or a longer mask.

    Checked here rather than as a lookbehind, which would keep the regex from
    skipping ahead to its first character.
    """
    before = text[at - 1] if at else " "
    if before.isascii() and before.isalnum() or before in "*•…":
        return False
    return not _MASKED_HEAD.search(text[max(0, at - 6):at])


def _word_before_value(text: str, at: int, stop: int) -> str:
    """The word before a partial value whose last four digits start at *at*.

    Steps back over up to four more characters of the value ("4K" in
    "4K2287"), the masking, and a ":" or ")".
    """
    i = at
    while i > stop and at - i < 4 and text[i - 1].isascii() and text[i - 1].isalnum():
        i -= 1
    while i > stop:
        if text[i - 1] in "xX":  # a mask, "xxxx-", but not the x of "six"
            k = i
            while k > stop and text[k - 1] in "xX":
                k -= 1
            if i - k < 3:
                break
            i = k
        elif text[i - 1] in "*•… -:)\t\u00a0\u202f":
            i -= 1
        else:
            break
    j = i
    while j > stop and text[j - 1].isalpha():
        j -= 1
    if (j == i and i > stop and text[i - 1] in "45678"  # "(last 4)"
            and (i < 2 or not (text[i - 2].isascii() and text[i - 2].isalnum()))):
        j -= 1
    return text[j:i].lower()


#: ``Detection.rule`` of a partial value found behind its label (rules-engine#222).
_PARTIAL_RULES = {
    EntityType.VIN: "Partial VIN behind its label",
    EntityType.CREDIT_CARD: "Partial card number behind its label",
}


def detect_partial_values(text: str) -> list[Detection]:
    """The visible end of a VIN or card number behind its label (rules-engine#212).

    "VIN ending 4471", "VIN (last six): 4K2287", "Visa se terminant par
    4417", "card ending xxxx-xxxx-xxxx-6620", "Visa **** 4419", and a masked
    card number on its own, "**** **** **** 4417". The span covers any
    masking printed with the digits.
    """
    found: dict[int, Detection] = {}

    def add(start: int, end: int, entity_type: EntityType, rule: str) -> None:
        if start not in found or found[start].end < end:
            found[start] = Detection(
                entity_type=entity_type, start=start, end=end,
                text=text[start:end], source=DetectionSource.RULES,
                country=None, confidence="high", rule=rule,
            )

    for d in _FOUR_DIGITS.finditer(text):
        window = max(text.rfind("\n", 0, d.start()) + 1, d.start() - 100)
        if _word_before_value(text, d.start(), window) not in _CONNECTOR_LAST_WORDS:
            continue
        # One character past the digits, so the pattern's lookahead sees it.
        for m in _PARTIAL_AFTER_CONNECTOR.finditer(text[window:d.end() + 1]):
            if window + m.end() != d.end():
                continue
            entity_type = _partial_type(text, window + m.start(), m.group(2))
            if entity_type is not None:
                add(window + m.start(1 if m.group(1) else 2), d.end(), entity_type,
                    _PARTIAL_RULES[entity_type])
            break
    # Every mask the two patterns below accept has one of these in it.
    if any(mask in text for mask in ("***", "•••", "…", "xxxx", "XXXX")):
        card = EntityType.CREDIT_CARD
        for m in _PARTIAL_AFTER_MASK.finditer(text):
            if (_mask_starts_here(text, m.start())
                    and _partial_type(text, m.start(), m.group(2)) is card):
                add(m.start(1), m.end(2), card, _PARTIAL_RULES[card])
        for m in _MASKED_PAN.finditer(text):
            if _mask_starts_here(text, m.start()):
                add(m.start(), m.end(), EntityType.CREDIT_CARD, "Masked card number")
    return sorted(found.values(), key=lambda d: d.start)


# ── Card numbers behind their label ────────────────────────────────────

#: A run of 12-19 digits, compact or in groups of 3-6 (rules-engine#213).
#: Spelled out for the same reason as _FOUR_DIGITS.
_CARD_DIGITS = re.compile(
    r"[0-9][0-9][0-9](?:[0-9]|[ \-.](?=[0-9]))(?:[0-9]|[ \-.](?=[0-9])){8,21}")
_CARD_GROUP_SEP = re.compile(r"[ \-.]")
#: A gap that says the number belongs to something else: an account, or
#: another number in between.
_CARD_GAP_STOP = re.compile(
    r"[0-9]{6}|(?<![A-Za-zÀ-ÿ])(?:iban|account|konto|compte|rekening|conto|cuenta|bic"
    r"|order|invoice|ref|bestell|rechnung|facture|commande|factuur|ordine|fattura"
    r"|pedido|factura)",
    re.IGNORECASE,
)
#: A sentence ends between label and number: "Ma carte corporate. Le 4539…".
#: "Nr. 4539…" and "card no. 5425…" go on.
_SENTENCE_BREAK = re.compile(r"\.\s+[A-ZÀ-Ý]")
#: Cards that are not payment cards, named in the label or just around it:
#: "Carte Vitale", "e-card" and "Versichertenkarte" carry a health number,
#: "carte grise" a vehicle's papers, "karta lojalnościowa" a loyalty number,
#: a SIM card its ICCID.
_NOT_A_PAYMENT_CARD = re.compile(
    r"vitale|grise|identit|loyal|lojal|fid[ée]lit|member|mitglied|kunden|klant"
    r"|gesundheit|versicher|sant[ée]|health|insurance|e-card|bonus|treue|bibliot"
    r"|library|(?<![A-Za-z])sim(?![A-Za-z])",
    re.IGNORECASE,
)


def detect_labelled_card_numbers(text: str) -> list[Detection]:
    """A full card number behind a card label, in a shape the pattern lacks.

    "Kartennummer: 3714496359590" (13 digits). The label is on the same line,
    at most 45 characters before the number, with no other number or account
    word in between. The number must pass Luhn: a label does not rescue a
    failed check digit, for the reason given at _RESCUE_TARGETS in engine.py.
    """
    out = []
    for m in _CARD_DIGITS.finditer(text):
        start, end = m.start(), m.end()
        before = text[start - 1] if start else " "
        after = text[end] if end < len(text) else " "
        if before.isascii() and before.isalnum() or before in "-./" or after.isalnum():
            continue
        groups = _CARD_GROUP_SEP.split(m.group())
        digits = "".join(groups)
        if not 12 <= len(digits) <= 19:
            continue
        if len(groups) > 1 and (len(set(_CARD_GROUP_SEP.findall(m.group()))) > 1
                                or not all(3 <= len(g) <= 6 for g in groups)):
            continue
        if not VALIDATORS["luhn"](digits):
            continue
        if _MASKED_HEAD.search(text[max(0, start - 6):start]):
            continue
        if len(set(digits)) == 1:  # "0000 0000 0000 0000", a placeholder
            continue
        found = _label_before(text, start)
        if (found is None or found[0] is not EntityType.CREDIT_CARD
                or len(found[1]) > 45 or _CARD_GAP_STOP.search(found[1])
                or _SENTENCE_BREAK.search(found[1])):
            continue
        # The label's own word and the one before it.
        line_start = text.rfind("\n", 0, start) + 1
        named = text[max(line_start, start - len(found[1]) - 30):start - len(found[1])]
        if _NOT_A_PAYMENT_CARD.search(named + found[1]):
            continue
        out.append(Detection(
            entity_type=EntityType.CREDIT_CARD, start=start, end=end, text=m.group(),
            source=DetectionSource.RULES, country=None, confidence="high",
            rule="Card number behind its label",
        ))
    return out


def detect_structural_dob(text: str) -> list[Detection]:
    """Run all structural DOB detectors. Returns combined results."""
    results: list[Detection] = []
    results.extend(detect_json_dob(text))
    results.extend(detect_csv_dob(text))
    return results
