"""Greece (EL) PII patterns."""
from __future__ import annotations

from euredact.rules.countries._base import CountryConfig, PatternDef
from euredact.types import EntityType


class ELConfig(CountryConfig):
    def __post_init__(self) -> None:
        self.code = "EL"
        self.name = "Greece"
        self.patterns = [
            # AFM (Tax ID, 9 digits)
            PatternDef(entity_type=EntityType.TAX_ID, pattern=r"\b\d{9}\b",
                       validator="greek_afm",
                       description="Greek AFM — 9 digits with mod-11 check"),
            # AMKA (Social Security, 11 digits with Luhn)
            PatternDef(entity_type=EntityType.NATIONAL_ID, pattern=r"\b\d{11}\b",
                       validator="greek_amka",
                       description="Greek AMKA — 11 digits with Luhn check"),
            # IBAN
            PatternDef(entity_type=EntityType.IBAN,
                       pattern=r"\bGR\d{2}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{3}\b",
                       validator="iban", description="Greek IBAN — grouped"),
            PatternDef(entity_type=EntityType.IBAN, pattern=r"\bGR\d{25}\b",
                       validator="iban", description="Greek IBAN — compact"),
            # VAT
            PatternDef(entity_type=EntityType.VAT, pattern=r"\bEL[\s.]?\d{9}\b",
                       validator=None, description="Greek VAT — EL + 9 digits"),
            # Phone (mobile 69X, landline 2XX)
            PatternDef(entity_type=EntityType.PHONE,
                       pattern=r"\b69\d[\s\-]?\d{3,4}[\s\-]?\d{4}\b",
                       validator=None, description="Greek mobile phone — 69X XXXX XXXX"),
            PatternDef(entity_type=EntityType.PHONE,
                       pattern=r"\b69\d{8}\b",
                       validator=None, description="Greek mobile phone — compact"),
            PatternDef(entity_type=EntityType.PHONE,
                       # Ten digits split once elsewhere: "6944 127305",
                       # "694 7182536", "69447 18253". "6944 127305" passed the
                       # Austrian SVNR check instead (rules-engine#238).
                       pattern=r"\b69(?:\d{2}[\s\-]\d{6}|\d[\s\-]\d{7}|\d{3}[\s\-]\d{5})\b",
                       validator=None, description="Greek mobile phone — 69XX XXXXXX"),
            PatternDef(entity_type=EntityType.PHONE,
                       # 21-28: no Greek area code starts 20 or 29, and
                       # without this "2026-014482", a year-prefixed case
                       # number, was a Greek landline (rules-engine#188).
                       pattern=r"\b2[1-8]\d{0,2}[\s\-]?\d{3,4}[\s\-]?\d{3,4}\b",
                       validator=None, description="Greek landline — 2XX XXX XXXX"),
            PatternDef(entity_type=EntityType.PHONE,
                       # A five-digit area code, as provincial numbers are
                       # written: "26510 74219". The pattern above allows at
                       # most four digits before its first gap, so every such
                       # number was left in clear (rules-engine#239).
                       pattern=r"\b2[1-8]\d{3}[\s\-]\d{5}\b",
                       validator=None,
                       description="Greek landline — 5-digit area code, 2XXXX XXXXX"),
            PatternDef(entity_type=EntityType.PHONE,
                       pattern=r"\+30\s?\d{2,4}[\s\-]?\d{3,4}[\s\-]?\d{3,4}",
                       validator=None, description="Greek international phone — +30"),
            # Postal Code (XXX XX). "ΤΚ 11472" writes the label without its
            # dots, and was left in clear (rules-engine#236).
            PatternDef(entity_type=EntityType.POSTAL_CODE, pattern=r"\b\d{3}\s?\d{2}\b",
                       validator=None, description="Greek postal code — XXX XX",
                       context_keywords=["Τ.Κ.", "Τ.Κ ", "ΤΚ ", "ΤΚ:", "ταχυδρομικός", "address",
                                         "Address:", "Postal:", "διεύθυνση", "οδός"],
                       requires_context=True),
            # Identifiers with no checksum and a shape too common to match
            # bare, so each only behind its Greek label (rules-engine#236).
            # A pattern that starts with a Greek letter opens with a
            # lookbehind, not \b: JavaScript's \b is ASCII-only and never
            # matched before one.
            # The identity card (ΑΔΤ): two capitals, Greek or Latin, then six
            # digits, "ΑΗ 527194", "ΑΚ482915".
            PatternDef(entity_type=EntityType.NATIONAL_ID,
                       pattern=r"(?<!\w)[Α-ΩA-Z]{2}[\s\-]?\d{6}\b",
                       validator=None, description="Greek identity card (ΑΔΤ) — 2 letters + 6 digits, behind its label",
                       context_keywords=["ΑΔΤ", "Α.Δ.Τ", "ταυτότητας", "ταυτοτητας"],
                       requires_context=True),
            # A plate: three of the letters Greek and Latin share, then four
            # digits, "ΙΚΗ-4521", "ΥΧΒ 2280". Bare, the shape is also a
            # ministerial decision number ("ΚΥΑ 1234").
            PatternDef(entity_type=EntityType.LICENSE_PLATE,
                       pattern=r"(?<!\w)[ΑΒΕΗΙΚΜΝΟΡΤΥΧΖABEHIKMNOPTXYZ]{3}[\s\-]?\d{4}\b",
                       validator=None, description="Greek license plate — 3 letters + 4 digits, behind its label",
                       context_keywords=["κυκλοφορίας", "κυκλοφοριας", "πινακίδα", "πινακιδα",
                                         "οχήματος", "οχηματος"],
                       requires_context=True),
            PatternDef(entity_type=EntityType.PASSPORT, pattern=r"(?<!\w)[Α-ΩA-Z]{2}\d{7}\b",
                       validator=None, description="Greek passport — 2 letters + 7 digits, behind its label",
                       context_keywords=["διαβατήρ", "διαβατηρ"],
                       requires_context=True),
            PatternDef(entity_type=EntityType.DRIVERS_LICENSE, pattern=r"\b\d{9}\b",
                       validator=None, description="Greek driving licence — 9 digits, behind its label",
                       context_keywords=["άδεια οδήγησης", "αδεια οδηγησης", "άδειας οδήγησης",
                                         "αδειας οδηγησης", "δίπλωμα οδήγησης", "διπλωμα οδηγησης"],
                       requires_context=True),
            # The social-insurance register number (ΑΜ ΙΚΑ, now e-ΕΦΚΑ): seven
            # digits. "ικα" alone sits inside ordinary words ("ελληνικά").
            PatternDef(entity_type=EntityType.SSN, pattern=r"\b\d{7}\b",
                       validator=None, description="Greek social insurance number (ΑΜ ΕΦΚΑ / ΙΚΑ) — 7 digits, behind its label",
                       # The ΑΜ forms only: "Αρ. μητρώου εργοδότη e-ΕΦΚΑ" is the
                       # employer's register, an INTERNAL_ID (rules-engine#238).
                       context_keywords=["αμ εφκα", "α.μ. εφκα", "α.μ.εφκα", "αμ ε.φ.κ.α", "αμ e-εφκα",
                                         "αμ ικα", "α.μ. ικα", "α.μ.ικα", "μητρώου ικα", "μητρώου εφκα",
                                         "am ika", "a.m. ika", "am efka"],
                       requires_context=True),
        ]
