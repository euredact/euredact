"""United Kingdom (UK) PII patterns."""
from __future__ import annotations

from euredact.rules.countries._base import CountryConfig, PatternDef
from euredact.types import EntityType

#: What names a Unique Taxpayer Reference (rules-engine#137).
_UTR_LABELS = ["UTR:", "UTR ", "UTR-", "(UTR", "_utr", "utr_", "UTR number", "Unique Taxpayer Reference", "Unique Tax Reference", "taxpayer reference"]

#: What names a vehicle registration mark (rules-engine#214).
_PLATE_LABELS = ["registration", "reg.", "reg:", "reg no", "number plate", "licence plate", "license plate", "VRM", "VRN"]


class UKConfig(CountryConfig):
    def __post_init__(self) -> None:
        self.code = "UK"
        self.name = "United Kingdom"
        self.patterns = [
            # A sort code behind its label. It used to be found only as a
            # Portuguese plate shape retyped by the label; Portugal's plates are
            # now matched in their real formats, and NN-NN-NN is not one of
            # them (rules-engine#126).
            PatternDef(entity_type=EntityType.BANK_ACCOUNT, pattern=r"\b\d{2}-\d{2}-\d{2}\b",
                       validator=None, description="UK sort code — NN-NN-NN, behind its label",
                       context_keywords=["sort code", "sortcode", "sort-code"], requires_context=True),
            # Healthcare-provider numbers, behind their label: no shape of their own, so without a pattern nothing claimed them, or a phone or a foreign checksum did (canon HEALTHCARE_PROVIDER; rules-engine#111).
            PatternDef(entity_type=EntityType.HEALTHCARE_PROVIDER, pattern=r"\b\d{7}\b",
                       validator=None, description="UK GMC number — 7 digits",
                       context_keywords=["GMC number", "GMC no", "GMC reference", "GMC reg", "GMC:", "GMC-Nr", "General Medical Council"], requires_context=True),
            # National Insurance Number: LL NN NN NN L. A social-security
            # number, so SSN: the canon defaults NINO to SSN and keeps TAX_ID
            # for a purely fiscal form, which no pattern can see
            # (rules-engine#47).
            PatternDef(entity_type=EntityType.SSN,
                       pattern=r"\b[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z]\s?\d{2}\s?\d{2}\s?\d{2}\s?[ABCD]\b",
                       validator=None,
                       description="UK National Insurance Number — NINO"),
            # NHS Number: 10 digits (XXX XXX XXXX)
            PatternDef(entity_type=EntityType.HEALTH_INSURANCE,
                       pattern=r"\b\d{3}\s?\d{3}\s?\d{4}\b",
                       validator="uk_nhs",
                       description="UK NHS Number — 10 digits with mod-11 check",
                       context_keywords=["NHS", "NHS number", "health number", "NHS no"],
                       requires_context=True),
            # Unique Taxpayer Reference: ten digits, often 5 + 5, behind its
            # label. The canon's TAX_ID for the UK; without a pattern a
            # labelled UTR was left in the text (rules-engine#137). Ten digits
            # are also a phone or an NHS number, so the label gates both forms;
            # the checksum one is the stronger claim, and the bare one covers a
            # UTR whose check digit fails, as the AHV number does (#82). The
            # labels are delimited: matching is by substring, and a bare "utr"
            # sits inside "Utrecht" and "neutral".
            PatternDef(entity_type=EntityType.TAX_ID, pattern=r"\b\d{5} ?\d{5}\b",
                       validator="uk_utr", description="UK UTR — 10 digits with check digit, behind its label",
                       context_keywords=_UTR_LABELS, requires_context=True),
            PatternDef(entity_type=EntityType.TAX_ID, pattern=r"\b\d{5} ?\d{5}\b",
                       validator=None, description="UK UTR — 10 digits, check digit not required beside its label",
                       context_keywords=_UTR_LABELS, requires_context=True),
            # IBAN
            PatternDef(entity_type=EntityType.IBAN,
                       pattern=r"\bGB\d{2}\s?[A-Z]{4}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{2}\b",
                       validator="iban", description="UK IBAN — grouped"),
            PatternDef(entity_type=EntityType.IBAN,
                       pattern=r"\bGB\d{2}[A-Z]{4}\d{14}\b",
                       validator="iban", description="UK IBAN — compact"),
            # VAT
            PatternDef(entity_type=EntityType.VAT,
                       pattern=r"\bGB[\s.]?\d{3}[\s.]?\d{4}[\s.]?\d{2}\b",
                       validator=None, description="UK VAT — GB + 9 digits"),
            # Phone (mobile: 07XXX XXXXXX)
            PatternDef(entity_type=EntityType.PHONE,
                       pattern=r"\b07[4-9]\d{2}[\s\-]?\d{3}[\s\-]?\d{3}\b",
                       validator=None, description="UK mobile — 07XXX XXX XXX"),
            PatternDef(entity_type=EntityType.PHONE,
                       pattern=r"\b07[4-9]\d{8}\b",
                       validator=None, description="UK mobile — compact"),
            # Landline: 01XX/02X XXX XXXX or 0XXX XXX XXXX
            PatternDef(entity_type=EntityType.PHONE,
                       pattern=r"\b0[12]\d{2}[\s\-]?\d{3}[\s\-]?\d{4}\b",
                       validator=None, description="UK landline — 01XX/02XX XXX XXXX"),
            PatternDef(entity_type=EntityType.PHONE,
                       pattern=r"\b0[12]\d{2}[\s\-]?\d{4}[\s\-]?\d{4}\b",
                       validator=None, description="UK landline — 01XX XXXX XXXX"),
            PatternDef(entity_type=EntityType.PHONE,
                       pattern=r"\b0[12]\d{9,10}\b",
                       validator=None, description="UK landline — compact"),
            # International
            PatternDef(entity_type=EntityType.PHONE,
                       pattern=r"\+44\s?\d{2,4}[\s\-]?\d{3,4}[\s\-]?\d{3,4}",
                       validator=None, description="UK international phone — +44"),
            # Licence plate, current format AA99 AAA (rules-engine#214). There was
            # no UK plate pattern at all, so "Registration mark: GU92 KPD" stayed
            # in clear. The spaced form needs no label: two letters, two digits,
            # three letters, never I or Q, is not a word or a postcode. The
            # compact AA99AAA needs one.
            PatternDef(entity_type=EntityType.LICENSE_PLATE,
                       pattern=r"\b[A-HJ-PR-Y]{2}[0-9]{2} [A-HJ-PR-Z]{3}\b",
                       validator=None, description="UK licence plate — AA99 AAA"),
            PatternDef(entity_type=EntityType.LICENSE_PLATE,
                       pattern=r"\b[A-HJ-PR-Y]{2}[0-9]{2}[A-HJ-PR-Z]{3}\b",
                       validator=None,
                       description="UK licence plate — AA99AAA, behind its label",
                       context_keywords=_PLATE_LABELS, requires_context=True),
            # Postcode (A9 9AA, A99 9AA, A9A 9AA, AA9 9AA, AA99 9AA, AA9A 9AA)
            PatternDef(entity_type=EntityType.POSTAL_CODE,
                       pattern=r"\b[A-Z]{1,2}\d[A-Z\d]?\s?\d[A-Z]{2}\b",
                       validator=None, description="UK postcode"),
        ]
