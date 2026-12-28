"""Shared (EU-wide) PII patterns: email, generic IBAN, international phone, dates, digital IDs."""

from __future__ import annotations

from euredact.rules.countries._base import CountryConfig, PatternDef
from euredact.rules.validators import IBAN_LENGTHS
from euredact.types import EntityType


def _build_iban_pattern() -> str:
    """Build a country-independent IBAN pattern from the ISO 13616 length table.

    An IBAN carries its own country code and a mod-97 checksum, so it is
    self-identifying and must never depend on the caller's ``countries=[...]``
    setting — a Belgian account in an Austrian file is still an account.

    Each alternative pins the *exact* character count for its country, which
    stops the match absorbing a following word: without it, greedy matching
    turns ``BE68 5390 0754 7034 KBC`` into one over-long candidate that fails
    mod-97 and is lost entirely.
    """
    alternatives = [
        # 2-letter country + 2 check digits, then exactly (length - 4) more
        # alphanumerics, each optionally preceded by a space or hyphen, or by a
        # line break and its indentation: a letter or a PDF wraps an IBAN
        # between groups ("PL61 1090 1014\n  0000 0712 1981 2874"), and the
        # second line was left visible with part of it read as a phone
        # (rules-engine#138). The exact length and mod-97 still decide.
        f"{code}\\d{{2}}(?:(?:[ \\-]|\\r?\\n[ \\t]*)?[A-Z0-9]){{{length - 4}}}"
        for code, length in sorted(IBAN_LENGTHS.items())
    ]
    return r"\b(?:" + "|".join(alternatives) + r")\b"


_GENERIC_IBAN = _build_iban_pattern()


#: Words that name a travel document, in the official languages of the 31
#: countries this engine covers, plus English.
#:
#: Shared by every passport pattern. Before this existed each country kept its
#: own list, so a passport was only recognised when its *shape* and its *label*
#: came from the same country: `Reisepass: CA1234567` was missed because the
#: German pattern rejects that alphabet while the Dutch pattern, whose shape
#: fits, had never heard of "Reisepass". A foreign passport recorded in a
#: German, Polish or Greek document is the ordinary case, not the exotic one
#: (issue rules-engine#23).
#: Every way the documents this engine sees introduce a date of birth.
#:
#: DOB recall was 62.8% -- 33,441 unmasked birth dates, the largest recall gap
#: in the evaluation -- because this vocabulary covered seven languages of
#: thirty-one. The distribution proved it was coverage and not capability:
#: eleven countries scored exactly 100% (German, Dutch, French, Spanish,
#: Portuguese -- the listed languages) while twenty sat at 42-51%
#: (rules-engine#38).
#:
#: Two gaps were *inside* covered languages and are the reason UK, IE and IT
#: were not at 100% either: bare ``born`` and the slash form ``nato/a il``.
#:
#: Matching is substring, not word-boundary, so every entry was screened
#: against the 29.2-million-character corpus for occurrences inside a longer
#: word. Two were rejected by that screen:
#:
#: * ``fædd`` -- lives inside ``fæddur``, so it adds nothing and doubles the
#:   hits. ``fæddur`` is listed instead.
#: * ``born`` -- found inside ``gabornagy`` and ``gabornemeth``, Hungarian
#:   names appearing as e-mail local parts. ``"born "`` with the trailing space
#:   has 5,581 corpus hits and no embedded occurrences, so that is the form
#:   listed. The same reasoning kept bare ``pass`` out of PASSPORT_CONTEXT.
DOD_CONTEXT = [
    "overleden", "overlijdensdatum", "date de décès", "décédé le",
    "date of death", "Sterbedatum", "verstorben am", "gestorven",
    "death date", "died on", "mort le", "décès",
    # The window used to find these through some other word
    # nearby; a label now has to be the date's own (#52).
    "datum van overlijden", "décédée le", "Sterbetag",
]


#: An assigned value: not opened by a quote or bracket, at least eight
#: characters, and not ended by punctuation or a closer (rules-engine#35, #126).
#: Written as `\S{6}` and then runs of closing punctuation (at most 64) each
#: followed by a character that may end the value: what `\S{6,}[^...]` reads,
#: in one way only. As `\S{6,}` it scanned to the end of a word of "::" and
#: back from every colon (rules-engine#307).
_ASSIGNED = (r"[^\s\"'`\[\]{}()<>„“”«»‚‘’]\S{6}"
             r"(?:[.,;:!?)'\"\]}`“”»‘’]{0,64}[^\s.,;:!?)'\"\]}`“”»‘’])+")

#: A quoted assigned value: exactly what the quotes hold (rules-engine#126).
_QUOTED_ASSIGNED = "|".join(
    rf"(?<=[:=]{gap}{q})[^\s{q}]{{8,}}(?={q})"
    for q in ('"', "'", "`") for gap in (" ", ""))


def _written_date_pattern() -> str:
    """Day, month as a word, year: "4. März 1948", "2 January 1943".

    The month names are the suppressors' list (one list, kept in sync with the
    TypeScript port), with capitalised forms, since patterns are matched case
    sensitively. Imported here rather than at module level to keep the
    country tables free of a dependency on the suppressors at import time.
    """
    from euredact.rules.suppressors import _MONTH_NAMES

    names = {m for m in _MONTH_NAMES.split("|") if m}
    names |= {m[:1].upper() + m[1:] for m in names}
    months = "|".join(sorted(names, key=len, reverse=True))
    return (r"\b(?:0?[1-9]|[12][0-9]|3[01])\.?\s+(?:" + months
            + r")\.?\s+(?:19|20)\d{2}\b")


DOB_CONTEXT = [
    # Germanic / Romance — the original set, kept verbatim.
    "geboren", "geboortedatum", "date de naissance", "né le", "née le",
    "né(e) le", "nee le", "nee(e) le",
    "date of birth", "DOB", "Geburtsdatum", "geboren am", "geboren op",
    "nascido", "nacido", "data di nascita", "nato il", "nata il",
    "geb.", "geb.datum", "geb ", "birth date", "birthday",
    "naissance", "geboorte", "geburtstag",
    # English and Italian forms the list was missing.
    "born ", "d.o.b",
    "nato/a il",
    # Nordic.
    "født", "fødselsdato", "född", "födelsedatum",
    "syntynyt", "syntymäaika", "fæddur", "fæðingardagur",
    # Greek — Greece and Cyprus.
    "γεννηθείς", "γεννήθηκε", "ημερομηνία γέννησης",
    # West Slavic.
    "urodzony", "urodzona", "data urodzenia",
    # The usual abbreviation: "Adrian Jabłecki, ur. 11.12.1973" (#130).
    "ur.",
    "narozen", "datum narození", "narodený", "dátum narodenia",
    # Hungarian, Romanian, Bulgarian.
    "született", "születési", "născut", "născută", "data nașterii",
    "роден", "родена", "дата на раждане",
    # South Slavic.
    "rođen", "rođena", "datum rođenja", "rojen", "rojena", "datum rojstva",
    # Baltic.
    "sündinud", "sünniaeg", "dzimis", "dzimusi", "dzimšanas datums",
    "gimęs", "gimusi", "gimimo data",
    # Maltese, Irish, Turkish (Cyprus).
    "twieled", "twieldet", "data tat-twelid",
    "rugadh", "dáta breithe", "doğum tarihi",
]


PASSPORT_CONTEXT = [
    # English
    "passport", "passport no", "passport number", "travel document",
    # German / Austrian / Swiss
    "reisepass", "passnummer", "reisepassnummer", "reisepass-nr", "pass nr",
    "reisedokument",
    # Dutch / Flemish
    "paspoort", "paspoortnummer", "reisdocument", "identiteitsbewijs",
    # French
    "passeport", "numéro de passeport", "document de voyage",
    # Italian
    "passaporto", "numero di passaporto", "documento di viaggio",
    # Spanish
    "pasaporte", "número de pasaporte", "documento de viaje",
    # Portuguese
    "passaporte", "número do passaporte",
    # Nordic. The bare Scandinavian word for passport is "pass", and the
    # Finnish is "passi" -- both are omitted deliberately. Context matching is
    # substring, not word-boundary, so "pass" fires inside "password",
    # "Passwort", "passenger" and "Passstrasse", and "passi" inside "passive"
    # and "passing". Each of those masked an unrelated token as a passport,
    # and `db_password=...` took the span away from SECRET. Only the compound
    # forms, which cannot appear inside an unrelated word, are listed.
    "passnummer", "passnr", "passets nummer", "passin numero", "passinumero",
    # Danish. "pas" is the word, excluded like "pass"; the compounds are not
    # (rules-engine#188).
    "pasnummer", "pas nr", "pas-nr",
    # "Passet nr. …", "Dansk pas, nr. …" (rules-engine#195). Not bare
    # "passet": it is also the past participle of "passe", to look after.
    "passet nr", "passets nr", "pas, nr",
    # Estonian. "pass" alone is the word, and is excluded above as a
    # substring hazard, so only the compounds appear.
    "passi number", "passinumber",
    "vegabréf", "vegabréfsnúmer",
    # Baltic. Latvian "pase" is omitted for the same reason -- it sits inside
    # "phase" and "passed".
    # Lithuanian "pasas" is omitted on the same grounds as "pass": five
    # characters, no space, and it is also the Spanish word for raisins, so it
    # can appear in ordinary ES prose. The compound form carries Lithuanian.
    "paso numeris", "pases numurs",
    # Polish / Czech / Slovak / Slovene / Croatian
    "paszport", "numer paszportu", "cestovní pas", "číslo pasu",
    "cestovný pas", "potni list", "številka potnega lista",
    "putovnica", "broj putovnice",
    # Hungarian / Romanian / Bulgarian / Greek / Maltese
    "útlevél", "útlevélszám", "pașaport", "numărul pașaportului",
    "паспорт", "номер на паспорт", "διαβατήριο",
    "αριθμός διαβατηρίου", "passaport",
]


SECRET_CONTEXT = [
    # English
    "key", "token", "secret", "password", "credential",
    "api_key", "apikey", "api-key", "auth", "bearer",
    "aws_secret_access_key", "access_key", "private_key",
    "AES_KEY", "ENCRYPTION_KEY", "SIGNING_KEY",
    "ACCOUNT_SID", "AUTH_TOKEN", "TWILIO",
    "RAILS_SECRET", "SECRET_KEY_BASE", "DATABASE_URL",
    "NPM_TOKEN", "DIGITALOCEAN", "GOOGLE_API",
    "DB_PASS", "DB_PASSWORD", "DATASOURCE_PASSWORD",
    "JWT_SIGNING", "passwd", "DISCORD_TOKEN",
    # Dutch
    "wachtwoord", "sleutel", "geheim",
    # French
    "mot de passe", "mot_de_passe", "clé", "jeton",
    # German
    "Passwort", "Kennwort", "Schlüssel", "Geheimnis",
    # Italian
    "chiave", "segreto",
    # Spanish
    "contraseña", "clave",
    # Portuguese
    "senha", "chave",
    # Polish
    "hasło", "klucz",
    # Czech/Slovak
    "heslo", "kľúč",
    # Hungarian
    "jelszó", "kulcs",
    # Romanian
    "parola",
    # Nordic
    "lösenord", "nøkkel", "nyckel", "avain", "lykill",
    # Greek
    "κωδικός",
]


class SharedConfig(CountryConfig):
    """Patterns shared across all EU countries."""

    def __post_init__(self) -> None:
        self.code = "SHARED"
        self.name = "Shared EU Patterns"
        self.patterns = [
            # --- Email ---
            PatternDef(
                entity_type=EntityType.EMAIL,
                # The leading guard is a lookbehind, not \b: with \b the
                # local-part class (which contains ".") could start matching at
                # every offset inside a long dotted run, backtracking O(n^2) —
                # a 1 MB manifest or stack trace took hours. The lookbehind
                # pins the match to the true start of the run. Matches the
                # TypeScript pattern, which was already written this way.
                #
                # The apostrophe is allowed only *between* word characters.
                # It belongs in a local part -- RFC 5322 `atext` includes it,
                # and Irish and Italian surnames use it -- but putting it in
                # the class itself would let the match absorb a quote that
                # belongs to the surrounding text, turning `'john@x.ie'` into
                # a span that starts at the quote. Leaving it out entirely was
                # the leak this replaces: the match began after the
                # apostrophe, so `johno'neill@outlook.ie` masked as
                # `johno'[EMAIL]` and the surname stayed in the clear
                # (issue rules-engine#10).
                #
                # The second lookbehind is what keeps that affordable. With
                # only the first one, every apostrophe became a fresh start
                # offset -- `'` is not in the class, so the guard passed right
                # after it -- and each attempt then scanned the rest of the
                # run before failing: 64 KB of `x'x'x'...` took 12.8 s, the
                # same quadratic blowup the guard above exists to prevent.
                # Refusing to start after `<word-char>'` leaves one start per
                # run and takes that to 9 ms at 256 KB, while still allowing a
                # quoted address (`'john@x.ie'`), where the apostrophe follows
                # a non-word character.
                pattern=r"(?<![\w._%+\-])(?<![\w._%+\-]')[\w._%+\-]+(?:'[\w._%+\-]+)*@(?:[\w\-]+\.)+[a-zA-Z]{2,}\b",
                validator=None,
                description="Email address (RFC 5322 simplified)",
            ),
            # --- IBAN (any country) ---
            # Structure + mod-97 only. Country-specific IBAN patterns still
            # exist and win on identical spans; this one guarantees an IBAN is
            # never missed just because its country was not requested.
            PatternDef(
                entity_type=EntityType.IBAN,
                pattern=_GENERIC_IBAN,
                validator="iban",
                description="IBAN — any country (ISO 13616, mod-97 validated)",
            ),
            # --- International phone (E.164, any country) ---
            # Runs alongside the per-country patterns, which each hard-code a
            # single grouping and miss the rest: "+43 664 8213 907" was
            # invisible to the Austrian pattern, which expects an unbroken
            # subscriber number. A leading "+" is self-identifying, so this is
            # deliberately not country-gated.
            # Parentheses are matched as a pair inside one group rather than
            # as two independent optionals. `\\(?...\\)?` let the closing
            # parenthesis of the *surrounding* text join the number, so
            # "Call (+32 475 12 34 56) today." masked the ")" too and left
            # "Call ([PHONE] today." -- the punctuation vanished and
            # `detections[].text` carried a character that is not part of the
            # number (issue rules-engine#3). The pair form still accepts the
            # trunk prefix it was written for: "+32 (0)475 12 34 56".
            PatternDef(
                entity_type=EntityType.PHONE,
                pattern=r"\+\d{1,3}(?:[\s\-/]?(?:\(\d{1,4}\)|\d{1,4})){2,7}",
                validator="e164",
                description="International phone number (E.164) — any country",
            ),
            # --- Passport (any country) ---
            # The per-country patterns cover DE, NL and BE only; the other 27
            # had none, so a passport was recognised in three countries out of
            # thirty. This is the same argument as the E.164 phone rule above:
            # one country-independent shape, with the label carrying the
            # precision.
            #
            # The shapes come from the project canon
            # (`prompts/pii_definitions.md`, PASSPORT), not from invention:
            #
            #   EU pattern : 1-2 letters + 7 digits  (X1234567, AB1234567)
            #   UK         : 9 digits, optionally GBR-prefixed
            #
            # The canon's position is that the EU converged on one shape, so
            # 27 national regexes would contradict it as well as being
            # unverifiable -- the corpus carries passports for four countries,
            # and a wrong national pattern misses real passports, which is the
            # failure direction that matters.
            #
            # An earlier draft required a leading letter and so missed an
            # all-numeric passport entirely, the UK's own format among them.
            # Requiring *exactly* nine digits for the numeric form is what
            # keeps that safe: an eight-digit date such as 20240115 beside the
            # word "passport" is rejected on shape, before the label is even
            # consulted. BE and NL issue shorter forms (EH123456, 2+6) and
            # keep their own patterns, which rank above this one.
            #
            # `requires_context` is what makes a shape this generic safe: an
            # ICAO travel-document number is up to nine alphanumerics, which
            # on its own describes half the identifiers in this file. It never
            # fires without a passport word beside it, and it ranks below the
            # national patterns, so DE, NL and BE still decide their own cases
            # (issue rules-engine#23).
            PatternDef(
                entity_type=EntityType.PASSPORT,
                pattern=r"\b(?:GBR\d{9}|[A-Z]{1,2}\d{7}|\d{9})\b",
                validator=None,
                description="Passport number — any country, label-gated",
                context_keywords=PASSPORT_CONTEXT,
                requires_context=True,
            ),
            # --- BIC/SWIFT ---
            PatternDef(
                entity_type=EntityType.BIC,
                pattern=r"\b[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?\b",
                validator="bic",
                description="BIC/SWIFT code (8 or 11 characters)",
            ),
            # Space-separated form: "RZBA AT WW", "NICA BE BB". Written as a
            # separate pattern requiring a space between *every* group, rather
            # than making the spaces optional in the pattern above — optional
            # spaces would let "GEBABEBB KBC" match as one 11-character code
            # and claim the following word. Only a literal space is allowed,
            # so a match cannot span a line break.
            PatternDef(
                entity_type=EntityType.BIC,
                pattern=r"\b[A-Z]{4} [A-Z]{2} [A-Z0-9]{2}(?: [A-Z0-9]{3})?\b",
                validator="bic",
                description="BIC/SWIFT code (space-separated groups)",
            ),
            # --- Credit Card (Visa, Mastercard, Amex, Discover) ---
            # Discover, Mastercard's 2-series and an Amex printed 4-4-4-3 were
            # left in clear (rules-engine#213): "6011 4511 5447 9629",
            # "3707-2435-1841-108".
            # The 2-series only in its printed groups. Compact, its range
            # 2221-2720 is also every reference that starts with a date from
            # 2023-01 to 2027-12, YYMMDD plus a serial, and one in ten passes
            # Luhn: "Αρ. παραπεμπτικού: 2611270418552390" was a card
            # (rules-engine#237). A compact one behind a card label is still
            # found, by structural.detect_labelled_card_numbers.
            PatternDef(
                entity_type=EntityType.CREDIT_CARD,
                pattern=(
                    r"\b(?:"
                    r"4[0-9]{3}[\s\-]?[0-9]{4}[\s\-]?[0-9]{4}[\s\-]?[0-9]{4}"  # Visa
                    r"|5[1-5][0-9]{2}[\s\-]?[0-9]{4}[\s\-]?[0-9]{4}[\s\-]?[0-9]{4}"  # MC
                    r"|2(?:22[1-9]|2[3-9][0-9]|[3-6][0-9]{2}|7[01][0-9]|720)"
                    r"[\s\-][0-9]{4}[\s\-][0-9]{4}[\s\-][0-9]{4}"  # MC 2-series, grouped
                    r"|6(?:011|4[4-9][0-9]|5[0-9]{2})"
                    r"[\s\-]?[0-9]{4}[\s\-]?[0-9]{4}[\s\-]?[0-9]{4}"  # Discover
                    r"|3[47][0-9]{2}[\s\-]?[0-9]{6}[\s\-]?[0-9]{5}"  # Amex
                    r"|3[47][0-9]{2}[\s\-][0-9]{4}[\s\-][0-9]{4}[\s\-][0-9]{3}"  # Amex 4-4-4-3
                    r")\b"
                ),
                validator="luhn",
                description="Credit card number (Visa, Mastercard, Amex, Discover) with Luhn",
            ),
            # --- VIN ---
            PatternDef(
                entity_type=EntityType.VIN,
                pattern=r"\b[A-HJ-NPR-Z0-9]{17}\b",
                validator="vin",
                description="Vehicle Identification Number (ISO 3779)",
            ),
            # Behind its label, a VIN written in lower or mixed case, or in its
            # three sections (WMI-VDS-VIS, 3-6-8) with spaces or dashes. Both
            # were left in the clear end to end (rules-engine#110). The last four
            # characters are digits (ISO 3779), which keeps words out:
            # "PPS Number 2482031U" is 3-6-8 too.
            PatternDef(
                entity_type=EntityType.VIN,
                pattern=r"\b[A-HJ-NPR-Za-hj-npr-z0-9]{13}\d{4}\b",
                validator="vin",
                description="VIN — any case, behind its label",
                context_keywords=["VIN", "FIN:", "FIN-Nr", "FIN-Nummer", "Fahrgestellnummer", "Fahrzeug-Identifizierungsnummer", "Fahrzeugidentifizierungsnummer", "châssis", "chassis", "chassisnummer", "chasisnummer", "numéro de série", "vehicle identification", "numero di telaio", "telaio", "bastidor", "número de bastidor", "VIN-code", "VIN-kod"],
                requires_context=True,
            ),
            PatternDef(
                entity_type=EntityType.VIN,
                pattern=r"\b[A-HJ-NPR-Za-hj-npr-z0-9]{3}[\s\-][A-HJ-NPR-Za-hj-npr-z0-9]{6}[\s\-][A-HJ-NPR-Za-hj-npr-z0-9]{4}\d{4}\b",
                validator="vin",
                description="VIN — in sections (3-6-8), behind its label",
                context_keywords=["VIN", "FIN:", "FIN-Nr", "FIN-Nummer", "Fahrgestellnummer", "Fahrzeug-Identifizierungsnummer", "Fahrzeugidentifizierungsnummer", "châssis", "chassis", "chassisnummer", "chasisnummer", "numéro de série", "vehicle identification", "numero di telaio", "telaio", "bastidor", "número de bastidor", "VIN-code", "VIN-kod"],
                requires_context=True,
            ),
            # --- IPv4 ---
            PatternDef(
                entity_type=EntityType.IP_ADDRESS,
                pattern=(
                    r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}"
                    r"(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b"
                ),
                validator=None,
                description="IPv4 address",
            ),
            # --- IPv6 ---
            # Branch order is load-bearing: alternation is leftmost-FIRST, not
            # longest-match, so the form that consumes most must be tried
            # first. The previous pattern put the bare "X::" branch ahead of
            # the compressed forms, so `2001:db8::ff00:42:8329` matched only
            # `2001:db8::` and the interface identifier -- the most
            # identifying half -- survived into the "redacted" output
            # (issue rules-engine#5). The IPv4-embedded branches lead for the
            # same reason: every group of a dotted quad is also valid hex, so
            # a hex branch would otherwise stop inside it.
            #
            # `\b` is the wrong anchor here: ":" is a non-word character, so
            # `\b::` can never match at the start of a token and `:\b` never
            # at the end, which is why `::1` and `2001:db8::` were not
            # detected at all. Lookarounds bound the token instead; they cost
            # this pattern the RE2 prefilter, like the 11 others that opt out.
            # The right-hand class deliberately omits "." so a trailing
            # sentence period does not truncate the address.
            #
            # A bare "::" is not matched: it is the unspecified address, not
            # an identifier, and matching it would redact the scope operator
            # in `MyClass::method`.
            PatternDef(
                entity_type=EntityType.IPV6_ADDRESS,
                pattern=r"(?<![0-9A-Za-z_:.])(?:(?:[0-9A-Fa-f]{1,4}:){6}(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])|(?:[0-9A-Fa-f]{1,4}:){1,5}:(?:[0-9A-Fa-f]{1,4}:)*(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])|::(?:[0-9A-Fa-f]{1,4}:)*(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])|(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,7}(?::[0-9A-Fa-f]{1,4}){1,7}|(?:[0-9A-Fa-f]{1,4}:){1,7}:|:(?::[0-9A-Fa-f]{1,4}){1,7})(?:%[0-9A-Za-z][0-9A-Za-z._-]*)?(?![0-9A-Za-z_:])",
                validator=None,
                description="IPv6 address, including RFC 4291 zero-compression, IPv4-embedded and zone-index forms",
            ),
            # --- MAC Address (colon/dash: 00:1A:2B:3C:4D:5E) ---
            PatternDef(
                entity_type=EntityType.MAC_ADDRESS,
                pattern=r"\b(?:[0-9a-fA-F]{2}[:\-]){5}[0-9a-fA-F]{2}\b",
                validator=None,
                description="MAC address (colon or dash separated)",
            ),
            # MAC Address Cisco format (dot: 0670.3A83.C107)
            PatternDef(
                entity_type=EntityType.MAC_ADDRESS,
                pattern=r"\b[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\b",
                validator=None,
                description="MAC address (Cisco dot notation)",
            ),
            # --- IMEI (15 digits, Luhn check) ---
            # Luhn + TAC validation is strong enough to not require context
            PatternDef(
                entity_type=EntityType.IMEI,
                pattern=r"\b\d{15}\b",
                validator="imei",
                description="IMEI — 15 digits with Luhn check",
            ),
            # IMEI with separators: XX-XXXXXX-XXXXXX-X
            PatternDef(
                entity_type=EntityType.IMEI,
                pattern=r"\b\d{2}[\-\s]\d{6}[\-\s]\d{6}[\-\s]\d\b",
                validator="imei",
                description="IMEI — formatted with separators",
            ),
            # Behind "IMEI" (also "IMEISV", "IMEI/SV"): the 14-digit form
            # without its check digit, the 16-digit IMEISV, and a 15-digit IMEI
            # whose check digit fails. Each was left in the clear end to end
            # (rules-engine#110); the label is the evidence, as for the AHV in #82.
            PatternDef(
                entity_type=EntityType.IMEI,
                pattern=r"\b\d{14,16}\b",
                validator=None,
                description="IMEI / IMEISV — 14-16 digits, behind its label",
                context_keywords=["IMEI"],
                requires_context=True,
            ),
            # --- GPS Coordinates (decimal degrees) ---
            # Latitude: -90 to 90, Longitude: -180 to 180, at least 4 decimal places
            PatternDef(
                entity_type=EntityType.GPS_COORDINATES,
                pattern=(
                    r"-?(?:[1-8]?\d(?:\.\d{4,})|90(?:\.0{4,}))"
                    r"\s*[,;/]\s*"
                    r"-?(?:1[0-7]\d(?:\.\d{4,})|180(?:\.0{4,})|\d{1,2}(?:\.\d{4,}))"
                ),
                validator=None,
                description="GPS coordinates — decimal degrees (lat, lon) with 4+ decimals",
            ),
            # --- UUID (version 1–5, standard 8-4-4-4-12 hex format) ---
            PatternDef(
                entity_type=EntityType.UUID,
                pattern=r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-5][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}\b",
                validator=None,
                description="UUID (RFC 4122, versions 1-5)",
            ),
            # --- Social Media Handles (@username) ---
            # Must be preceded by whitespace or start-of-string, 1-30 alphanumeric/underscore/dot chars
            PatternDef(
                entity_type=EntityType.SOCIAL_HANDLE,
                # Unicode-aware: an ASCII-only class cannot match "@Ciarán"
                # at all, and the boundary rewrite used to paper over that by
                # stopping at "@Ciar" and masking a fragment while leaving "án"
                # in the clear. [^\W\d_] is "a letter in any script".
                pattern=r"(?<!\w)@[^\W\d_][\w.]{1,29}\b",
                validator=None,
                description="Social media handle (@username)",
            ),
            # --- Secret / API Key (known prefixes — always active) ---
            PatternDef(
                entity_type=EntityType.SECRET,
                pattern=r"\bAKIA[A-Z0-9]{16}\b",
                validator=None,
                description="AWS Access Key ID",
            ),
            PatternDef(
                entity_type=EntityType.SECRET,
                pattern=r"\bgh[poas]_[a-zA-Z0-9]{36,}\b",
                validator=None,
                description="GitHub token (PAT, OAuth, app, server)",
            ),
            PatternDef(
                entity_type=EntityType.SECRET,
                pattern=r"\bgithub_pat_[a-zA-Z0-9_]{22,}\b",
                validator=None,
                description="GitHub fine-grained personal access token",
            ),
            PatternDef(
                entity_type=EntityType.SECRET,
                pattern=r"\bgl[a-z]t-[a-zA-Z0-9_\-]{20,}\b",
                validator=None,
                description="GitLab token",
            ),
            PatternDef(
                entity_type=EntityType.SECRET,
                pattern=r"\bglpat-[a-zA-Z0-9_\-]{20,}\b",
                validator=None,
                description="GitLab PAT",
            ),
            PatternDef(
                entity_type=EntityType.SECRET,
                pattern=r"\b[sp]k_(?:live|test)_[a-zA-Z0-9]{24,}\b",
                validator=None,
                description="Stripe secret or publishable key",
            ),
            PatternDef(
                entity_type=EntityType.SECRET,
                pattern=r"\bsk-(?:ant-)?[a-zA-Z0-9\-_]{20,}\b",
                validator=None,
                description="OpenAI / Anthropic API key",
            ),
            PatternDef(
                entity_type=EntityType.SECRET,
                pattern=r"\bxox[bpas]-\d[\d\-]{10,}",
                validator=None,
                description="Slack numeric token",
            ),
            PatternDef(
                entity_type=EntityType.SECRET,
                pattern=r"\bxox[bpas]-[a-zA-Z0-9\-]{10,}",
                validator=None,
                description="Slack token",
            ),
            PatternDef(
                entity_type=EntityType.SECRET,
                pattern=r"\beyJ[a-zA-Z0-9_\-]+\.[a-zA-Z0-9_\-]+\.[a-zA-Z0-9_\-]+\b",
                validator=None,
                description="JWT token (3-part base64url)",
            ),
            PatternDef(
                entity_type=EntityType.SECRET,
                pattern=r"\bSG\.[a-zA-Z0-9_\-]{22}\.[a-zA-Z0-9_\-]{43}\b",
                validator=None,
                description="SendGrid API key",
            ),
            PatternDef(
                entity_type=EntityType.SECRET,
                pattern=r"\bhvs\.[a-zA-Z0-9_\-]{20,}\b",
                validator=None,
                description="Vault token",
            ),
            PatternDef(
                entity_type=EntityType.SECRET,
                pattern=r"\bkey-[a-f0-9]{20,}\b",
                validator=None,
                description="Mailgun key",
            ),
            PatternDef(
                entity_type=EntityType.SECRET,
                pattern=r"\bxapp-\d[\d\-]{20,}",
                validator=None,
                description="Slack app numeric token",
            ),
            PatternDef(
                entity_type=EntityType.SECRET,
                pattern=r"\bxapp-[a-zA-Z0-9\-]{20,}",
                validator=None,
                description="Slack app token",
            ),
            PatternDef(
                entity_type=EntityType.SECRET,
                pattern=r"\bdapi[a-f0-9]{32,}\b",
                validator=None,
                description="Databricks PAT",
            ),
            PatternDef(
                entity_type=EntityType.SECRET,
                pattern=r"\bnpm_[a-zA-Z0-9]{36,}\b",
                validator=None,
                description="npm token",
            ),
            PatternDef(
                entity_type=EntityType.SECRET,
                pattern=r"\bAIza[a-zA-Z0-9_\-]{35}\b",
                validator=None,
                description="Google API key",
            ),
            PatternDef(
                entity_type=EntityType.SECRET,
                pattern=r"\bdop_v1_[a-f0-9]{64}\b",
                validator=None,
                description="DigitalOcean token",
            ),
            PatternDef(
                entity_type=EntityType.SECRET,
                pattern=r"\bAC[a-f0-9]{32}\b",
                validator=None,
                description="Twilio Account SID",
            ),
            # Discord bot token (3-segment base64 with numeric first segment)
            PatternDef(
                entity_type=EntityType.SECRET,
                pattern=r"\b[MN][A-Za-z0-9]{23,}\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27,}\b",
                validator=None,
                description="Discord bot token",
            ),
            # PEM private key headers
            PatternDef(
                entity_type=EntityType.SECRET,
                pattern=r"-----BEGIN\s(?:RSA\s)?PRIVATE\sKEY-----[\s\S]{0,16384}?-----END\s(?:RSA\s)?PRIVATE\sKEY-----",
                validator=None,
                description="PEM private key",
            ),
            # AWS Secret Access Key (40 chars, base64 with +/ after an AKIA line)
            PatternDef(
                entity_type=EntityType.SECRET,
                pattern=r"(?<=aws_secret_access_key = )[A-Za-z0-9+/]{40}|(?<=aws_secret_access_key=)[A-Za-z0-9+/]{40}",
                validator=None,
                description="AWS Secret Access Key",
            ),
            # --- Secret / API Key (connection strings with embedded credentials) ---
            PatternDef(
                entity_type=EntityType.SECRET,
                # The tail stops at a quote: `DB_URL = "postgresql://...@db:5432/hr"`
                # took the closing quote in (rules-engine#126).
                pattern=r"(?:mongodb|mysql|postgres(?:ql)?|redis|amqp|rabbitmq)://[^\s:]{1,256}:[^\s@]{1,256}@[^\s\"'`]+",
                validator=None,
                description="Connection string with embedded credentials",
            ),
            # --- Secret / API Key (assignment-based: KEY=value or KEY: value) ---
            PatternDef(
                entity_type=EntityType.SECRET,
                # The final character may not be sentence punctuation. `[^\s]`
                # does not stop at a full stop, so "Reisepass: CA1234567." was
                # claimed as the ten-character span "CA1234567." -- a passport
                # number plus the sentence's period, masked as a credential
                # because a "credentials" word sat within the context window.
                # Widening a span over its neighbour's punctuation is the same
                # class as the phone pattern absorbing a trailing ")" in
                # rules-engine#3 (rules-engine#35).
                #
                # "]" and "}" are *allowed* as the final character, and ")" is
                # not. The span begins immediately after the ": ", so an opening
                # bracket is inside it and its closer balances -- excluding "]"
                # turned "[AKIA...]" into a span missing its bracket, which
                # masked to "[SECRET]]" and, worse, slipped past the
                # placeholder guard for "[POSTAL_CODE" (rules-engine#33). A
                # parenthesis is the other way round: "(secret: x)" opens
                # before the colon, so its ")" would be unbalanced.
                #
                # The value starts *after* an opening quote or bracket and ends
                # before its closer. Starting right after the ": " took the
                # quote in: `user = "svc_terraform"` was the span
                # `"svc_terraform`, and `cidrs = ["10.40.8.0/24"]` was
                # `["10.40.8.0/24"]` -- 98 of 292 SECRET spans on the IT/HR/MED
                # benchmark began or ended on one (rules-engine#126). With no
                # bracket ever opening the span, none may close it either, so
                # "[AKIA...]" now masks to "[[SECRET]]" (rules-engine#33).
                # A quoted value is what the quotes hold, closing punctuation
                # included: `$pwd = "Hiver122!"` is the password `Hiver122!`.
                pattern=_QUOTED_ASSIGNED
                        + r"|(?<=[:=] )" + _ASSIGNED + r"|(?<=[:=])" + _ASSIGNED
                        + r"|(?<=[:=] [\"'`\[{(])" + _ASSIGNED
                        + r"|(?<=[:=][\"'`\[{(])" + _ASSIGNED,
                validator="high_entropy",
                description="Assigned secret value",
                context_keywords=SECRET_CONTEXT,
                requires_context=True,
            ),
            # --- Secret / API Key (entropy-based fallback for longer tokens) ---
            PatternDef(
                entity_type=EntityType.SECRET,
                # Only the *trailing* \b is replaced. It could not match when
                # the token run ended on "-", "+" or "/", so the engine
                # backtracked across two overlapping quantified classes: an
                # ordinary dashed rule line ("x-----...") cost O(n^2), 39 s for
                # 80 KB. The lookahead simply asserts the run is over, which is
                # what \b was there to express, and it cannot fail after a
                # maximal run — so there is nothing to backtrack into.
                #
                # The leading \b stays. Replacing it with a class lookbehind
                # also worked and read more symmetrically, but it widened the
                # span leftwards over any "/" in front: an authorized_keys
                # entry then started "//..." , matched the protocol-relative
                # URL shape in `_URL_LIKE`, and was suppressed as an endpoint,
                # leaving the key in the clear. One label in the 152,300-
                # document corpus, and it was SSH key material.
                #
                # Base64 padding is now inside the span instead of trailing
                # outside it; that is the only intended difference.
                pattern=r"\b[A-Za-z0-9_\-+/]{24,}[A-Za-z0-9_\-+/=]*(?![A-Za-z0-9_\-+/=])",
                validator="high_entropy",
                description="High-entropy token near context keyword",
                context_keywords=SECRET_CONTEXT,
                requires_context=True,
            ),
            # --- Date of Birth (EU formats, requires context) ---
            PatternDef(
                entity_type=EntityType.DOB,
                pattern=r"\b(?:0[1-9]|[12][0-9]|3[01])[/.\-](?:0[1-9]|1[0-2])[/.\-](?:19|20)\d{2}\b",
                validator=None,
                description="Date in DD/MM/YYYY format (EU standard) — requires context",
                context_keywords=DOB_CONTEXT,
                requires_context=True,
            ),
            # --- Date of Death (requires context) ---
            PatternDef(
                entity_type=EntityType.DATE_OF_DEATH,
                pattern=r"\b(?:0[1-9]|[12][0-9]|3[01])[/.\-](?:0[1-9]|1[0-2])[/.\-](?:19|20)\d{2}\b",
                validator=None,
                description="Date of death — requires context",
                context_keywords=DOD_CONTEXT,
                requires_context=True,
            ),
            # --- Written-month dates: "4. März 1948", "2 January 1943" ---
            # Behind the same labels as the numeric forms. Without these a
            # birth date with the month as a word was not detected at all;
            # only its year was masked, by accident, as a postcode -- which
            # rules-engine#111 removed (rules-engine#115).
            PatternDef(
                entity_type=EntityType.DOB,
                pattern=_written_date_pattern(),
                validator=None,
                description="Date with a written month — requires context",
                context_keywords=DOB_CONTEXT,
                requires_context=True,
            ),
            PatternDef(
                entity_type=EntityType.DATE_OF_DEATH,
                pattern=_written_date_pattern(),
                validator=None,
                description="Date of death with a written month — requires context",
                context_keywords=DOD_CONTEXT,
                requires_context=True,
            ),
            # --- ISO date format YYYY-MM-DD (DOB, requires context) ---
            PatternDef(
                entity_type=EntityType.DOB,
                pattern=r"\b(?:19|20)\d{2}[/.\-](?:0[1-9]|1[0-2])[/.\-](?:0[1-9]|[12][0-9]|3[01])\b",
                validator=None,
                description="Date in YYYY-MM-DD format (ISO) — requires context",
                context_keywords=DOB_CONTEXT,
                requires_context=True,
            ),
        ]
