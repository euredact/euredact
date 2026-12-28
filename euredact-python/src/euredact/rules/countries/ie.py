"""Ireland (IE) PII patterns."""
from __future__ import annotations

from euredact.rules.countries._base import CountryConfig, PatternDef
from euredact.types import EntityType

#: The county and city codes of Irish plates, current and pre-2014.
_IE_COUNTIES = ("(?:CE|CN|CW|DL|KE|KK|KY|LD|LH|LK|LM|LS|MH|MN|MO|OY|RN|SO|TN|TS|WD|WH|WX|WW"
                "|C|D|G|L|T|W)")


class IEConfig(CountryConfig):
    def __post_init__(self) -> None:
        self.code = "IE"
        self.name = "Ireland"
        self.patterns = [
            # The PPSN is SSN, never NATIONAL_ID: Ireland has no national identity
            # number, so it is a separate social-services number (canon SSN,
            # 2026-07-14; rules-engine#111).
            PatternDef(entity_type=EntityType.SSN,
                       pattern=r"\b\d{7}[A-W][ABWTXZ]?\b",
                       validator="irish_pps",
                       description="Irish PPS Number — 7 digits + check letter(s)"),
            PatternDef(entity_type=EntityType.IBAN,
                       pattern=r"\bIE\d{2}\s?[A-Z]{4}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{2}\b",
                       validator="iban", description="Irish IBAN — grouped"),
            PatternDef(entity_type=EntityType.IBAN,
                       pattern=r"\bIE\d{2}[A-Z]{4}\d{14}\b",
                       validator="iban", description="Irish IBAN — compact"),
            PatternDef(entity_type=EntityType.VAT,
                       pattern=r"\bIE[\s.]?\d{7}[A-Z]\b",
                       validator=None, description="Irish VAT — IE + 7 digits + letter"),
            # Licence plate: year (2 digits, or 3 with the half-year), county
            # code, sequence: 211-D-34872, 08-KY-1234 (rules-engine#214). The
            # county code list keeps out other dashed numbers, and the
            # boundaries a MAC address: "16-CE-88-90-22-D3".
            PatternDef(entity_type=EntityType.LICENSE_PLATE,
                       pattern=(r"(?<![\-:])\b[0-9]{2}[12]?-" + _IE_COUNTIES
                                + r"-[0-9]{1,6}\b(?![\-:])"),
                       validator=None, description="Irish licence plate — 211-D-34872"),
            # Mobile: 08X/09X
            PatternDef(entity_type=EntityType.PHONE,
                       pattern=r"\b0[89]\d[\s\-]?\d{3}[\s\-]?\d{4}\b",
                       validator=None, description="Irish mobile — 08X XXX XXXX"),
            PatternDef(entity_type=EntityType.PHONE,
                       pattern=r"\b0[89]\d{8}\b",
                       validator=None, description="Irish mobile — compact"),
            # Landline: 01/0XX/0XXX
            PatternDef(entity_type=EntityType.PHONE,
                       pattern=r"\b0[1-9]\d{0,2}[\s\-]?\d{5,8}\b",
                       validator=None, description="Irish landline — 0XX XXXXXXX"),
            # International
            PatternDef(entity_type=EntityType.PHONE,
                       pattern=r"\+353\s?\d{1,3}[\s\-]?\d{3,4}[\s\-]?\d{3,4}",
                       validator=None, description="Irish international phone — +353"),
            PatternDef(entity_type=EntityType.POSTAL_CODE,
                       pattern=r"\b[A-Z]\d{2}\s?[A-Z0-9]{4}\b",
                       validator=None, description="Irish Eircode — A65 F4E2",
                       context_keywords=["Eircode", "postcode", "postal code", "address", "Address:", "Postal:"],
                       requires_context=True),
        ]
