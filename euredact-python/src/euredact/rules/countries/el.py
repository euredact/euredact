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
            # Postal Code (XXX XX)
            PatternDef(entity_type=EntityType.POSTAL_CODE, pattern=r"\b\d{3}\s?\d{2}\b",
                       validator=None, description="Greek postal code — XXX XX",
                       context_keywords=["Τ.Κ.", "ταχυδρομικός", "address", "Address:", "Postal:",
                                         "διεύθυνση", "οδός"],
                       requires_context=True),
        ]
