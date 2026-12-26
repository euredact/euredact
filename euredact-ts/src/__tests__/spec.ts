/**
 * Assertion tests for the detection contract.
 *
 * Mirrors the Python suite (tests/test_bic.py, test_postal_code.py,
 * test_international.py, test_api_contract.py) so the two engines cannot drift
 * silently. Run with `npm run test:spec`.
 */

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { COUNTRY_CONFIGS } from "../rules/countries/index.js";
import { EuRedact } from "../sdk.js";
import { EntityType, LEGACY_TYPE_ALIASES } from "../types.js";
import { setBicRegistry } from "../rules/bicRegistry.js";
import { resolveCountryCode } from "../rules/engine.js";
import { CUES, CUE_WINDOW, cuedType, retypedBy } from "../rules/cues.js";
import { validateBic, validateE164, validateIban } from "../rules/validators.js";
import * as api from "../index.js";

const sdk = new EuRedact();

let passed = 0;
const failures: string[] = [];

function test(name: string, fn: () => void): void {
  try {
    fn();
    passed++;
  } catch (e) {
    failures.push(`${name}\n      ${e instanceof Error ? e.message.split("\n")[0] : e}`);
  }
}

/** Detections of one type, as text. */
function of(text: string, country: string | null, type: EntityType): string[] {
  const r = sdk.redact(text, country ? { countries: [country] } : {});
  return r.detections.filter(d => d.entityType === type).map(d => d.text);
}

// ── BUG 1: BIC is gated, not shape-only ────────────────────────────────

const BIC_MUST_NOT: Array<[string, string]> = [
  ["DRINGEND", "DE"], ["MAANDELIJKS", "NL"], ["BENEFICIARY", "NL"],
  ["CUSTOMER", "NL"], ["GEGEVENS", "NL"], ["HOSPITAL", "UK"], ["PERSONAL", "UK"],
  ["DIAGNOSE", "DE"], ["ANAMNESE", "DE"], ["NACHNAME", "DE"], ["HELPDESK", "NL"],
  ["INCIDENT", "NL"], ["PAIEMENT", "FR"], ["FOURNISSEUR", "FR"], ["REFERENTIES", "NL"],
  ["CONCLUSIONS", "FR"], ["AUTOMATIQUE", "FR"], ["ARBEITGEBER", "DE"],
  ["ARBEITSZEIT", "DE"], ["NEXALINK", "NL"],
];
for (const [token, cc] of BIC_MUST_NOT) {
  test(`BIC rejects bare word ${token}`, () =>
    assert.deepEqual(of(token, cc, EntityType.BIC), []));
}

test("BIC rejects heading in context", () =>
  assert.deepEqual(of("QUEEN ELIZABETH HOSPITAL BIRMINGHAM", "UK", EntityType.BIC), []));
test("BIC rejects label-colon heading", () =>
  assert.deepEqual(of("DRINGEND: Frau Yilmaz ist verantwortlich.", "DE", EntityType.BIC), []));
test("BIC rejects all-caps line", () =>
  assert.deepEqual(of("GEGEVENS VAN DE BETROKKENE", "NL", EntityType.BIC), []));
test("BIC gate 0 beats context (word + IBAN nearby)", () =>
  assert.deepEqual(
    of("GEGEVENS\nIBAN: NL91 ABNA 0417 1643 00\nDeze gegevens zijn vertrouwelijk.", "NL", EntityType.BIC),
    []));

for (const bic of ["BBRUBEBB", "KREDBEBB", "BCEELULL", "ARSPBE22", "BNPAFRPPXXX", "GIBAATWWXXX", "ABNANL2A"]) {
  test(`BIC tier 1 keeps ${bic}`, () => assert.deepEqual(of(bic, "BE", EntityType.BIC), [bic]));
}
for (const bic of ["ABNANL9X", "INGBNL7Q", "BUNQNL4T", "TRIONL3M"]) {
  test(`BIC tier 1 keeps synthetic suffix ${bic}`, () =>
    assert.deepEqual(of(bic, "NL", EntityType.BIC), [bic]));
}
test("BIC tier 2 keyword", () =>
  assert.deepEqual(of("BIC: VOLKNL2A", "NL", EntityType.BIC), ["VOLKNL2A"]));
test("BIC tier 2 SWIFT-Code", () =>
  assert.deepEqual(of("SWIFT-Code: MEDBFRPP", "FR", EntityType.BIC), ["MEDBFRPP"]));
test("BIC tier 2 IBAN same line", () =>
  assert.deepEqual(of("Overboeking naar NL91 ABNA 0417 1643 00 via SOLAESM2.", "NL", EntityType.BIC), ["SOLAESM2"]));
// rules-engine#57: a letters-only registry miss needs a BIC/SWIFT label touching it.
test("BIC letters-only unlisted code is not admitted by context alone", () =>
  assert.deepEqual(of("Overboeking naar NL91 ABNA 0417 1643 00 via SOLAESMM.", "NL", EntityType.BIC), []));
test("BIC letters-only unlisted code behind a label is detected", () =>
  assert.deepEqual(of("IBAN NL91 ABNA 0417 1643 00, SWIFT-Code: SOLAESMM", "NL", EntityType.BIC), ["SOLAESMM"]));
test("BIC: a bank the GLEIF mapping knows needs no label beside an IBAN", () =>
  assert.deepEqual(of("Zahlung auf IBAN DE89 3704 0044 0532 0130 00 über COMMDEFF eingegangen.", "DE", EntityType.BIC), ["COMMDEFF"]));
test("BIC: a word starting with a real prefix is not a BIC in prose", () =>
  assert.deepEqual(of("Les DERNIERS chiffres sont publiés demain.", "FR", EntityType.BIC), []));
test("BIC tier 2 cue several lines away in one record", () =>
  assert.deepEqual(
    of("Overzicht\nIBAN: NL91 ABNA 0417 1643 00\nBedrag: 1.250,00 EUR\nDe tegenpartij gebruikt BOREHU2B hiervoor.",
       "NL", EntityType.BIC),
    ["BOREHU2B"]));
test("BIC label on line above (table layout)", () =>
  assert.deepEqual(of("BIC\nVIKKDKKK", "DK", EntityType.BIC), ["VIKKDKKK"]));
test("BIC no tier: mid-sentence, no cue", () =>
  assert.deepEqual(of("Das Projekt NEXALINK wurde gestartet.", "DE", EntityType.BIC), []));
test("BIC registry provider is consulted", () => {
  assert.deepEqual(of("ZQXWBE22 in het dossier.", "BE", EntityType.BIC), []);
  setBicRegistry(["ZQXWBE"]);
  sdk.clear();
  assert.deepEqual(of("ZQXWBE22 in het dossier.", "BE", EntityType.BIC), ["ZQXWBE22"]);
  setBicRegistry(null);
  sdk.clear();
});
test("validateBic requires a real ISO country", () => {
  assert.equal(validateBic("DEUTDEFF"), true);
  assert.equal(validateBic("AABORIHH"), false); // "RI" is not ISO 3166
});

// ── BUG 7: space-separated BICs ────────────────────────────────────────

for (const [bic, cc] of [["RZBA AT WW", "AT"], ["NICA BE BB", "BE"], ["GIBA AT WW", "AT"]] as const) {
  test(`spaced BIC ${bic}`, () => assert.deepEqual(of(`SWIFT: ${bic}`, cc, EntityType.BIC), [bic]));
}
test("spaced BIC does not absorb a following word", () =>
  assert.deepEqual(of("SWIFT: GEBABEBB KBC", "BE", EntityType.BIC), ["GEBABEBB"]));
test("spaced BIC does not span a line break", () =>
  assert.deepEqual(of("SWIFT: RZBA\nAT WW", "AT", EntityType.BIC), []));

// ── BUG 2: postal codes must not shred longer identifiers ──────────────

const inAddressDoc = (s: string) => `Anschrift: Hauptstrasse 5, 1010 Wien\n${s}\n`;
const SHRED = [
  "SV-Nummer: 1268 040390",
  "Policen-Nr. 0456.2398.71-02",
  "e-card Nr. 1234 5678 925",
  "Telefon: +43 664 8213 907",
  "Sachbearbeiter: Huber, DiNr. 4471",
  "Die Abteilung hat 2140 1.912 Patientinnen behandelt.",
  "Rechnung 2025/4471/02",
  "Seriennummer 7788-9900",
  "Konto 1234.5678",
  "Bestellnummer: 8899 0011",
];
for (const s of SHRED) {
  test(`postal not claimed in: ${s.slice(0, 34)}`, () =>
    assert.deepEqual(of(inAddressDoc(s), "AT", EntityType.POSTAL_CODE), ["1010"]));
}

const ADDRESSES: Array<[string, string, string[]]> = [
  ["Kaerntner Strasse 12/3, 1010 Wien", "AT", ["1010"]],
  ["Grote Markt 1, 2000 Antwerpen", "BE", ["2000"]],
  ["Bahnhofplatz 3, 5400 Baden", "CH", ["5400"]],
  ["PLZ: 1010\nOrt: Wien", "AT", ["1010"]],
  ["Anschrift: Musterstrasse 5, 10115 Berlin", "DE", ["10115"]],
  // Sentence-final: the separator rule must require a digit on the far side,
  // or every postal code ending a sentence is discarded.
  ["Domicilio: Palma, 13867. Pagos a IBAN.", "ES", ["13867"]],
  ["Adresse: Fribourg, 8386. Auszahlung folgt.", "CH", ["8386"]],
  ["Anschrift: Hauptstrasse 5, 1010 Wien.", "AT", ["1010"]],
  ["Anschrift: Hauptstrasse 5, 1010 Wien, Oesterreich", "AT", ["1010"]],
];
for (const [text, cc, expected] of ADDRESSES) {
  test(`postal detected: ${text.slice(0, 34)}`, () =>
    assert.deepEqual(of(text, cc, EntityType.POSTAL_CODE), expected));
}

test("structured postal forms unaffected (NL letters)", () =>
  assert.deepEqual(of("Postcode 1012 AB Amsterdam", "NL", EntityType.POSTAL_CODE), ["1012 AB"]));
test("postal never overlaps a structured span", () => {
  const r = sdk.redact("Anschrift: Hauptstrasse 5, 1010 Wien\nSV-Nummer: 1268 040390", { countries: ["AT"] });
  const structured = new Set([EntityType.PHONE, EntityType.SSN, EntityType.NATIONAL_ID, EntityType.BANK_ACCOUNT, EntityType.VAT]);
  for (const p of r.detections.filter(d => d.entityType === EntityType.POSTAL_CODE)) {
    for (const s of r.detections.filter(d => structured.has(d.entityType as EntityType))) {
      assert.ok(p.end <= s.start || p.start >= s.end, `${p.text} overlaps ${s.text}`);
    }
  }
});

// ── BUG 3: international + Austrian national phones ────────────────────

const PHONES: Array<[string, string]> = [
  ["+43 664 8213 907", "AT"], ["+43 664 8213907", "AT"], ["+43 1 53460 2215", "AT"],
  ["+43 (0)664 8213907", "AT"], ["+43-664-8213907", "AT"],
  ["+32 498 22 67 31", "BE"], ["+32 (0)2 555 12 34", "BE"],
  ["+31 20 916 34 70", "NL"], ["+31 6 23 45 67 89", "NL"], ["+31 (0)6 12345678", "NL"],
  ["+49 30 1234 5678", "DE"], ["+49 (0)30 12345678", "DE"],
  ["+33 6 12 34 56 78", "FR"], ["+353 87 123 4567", "IE"], ["+41 79 123 45 67", "CH"],
  ["+44 7911 123456", "UK"], ["+34 612 34 56 78", "ES"], ["+351 21 123 4567", "PT"],
  ["+48 22 123 45 67", "PL"], ["+47 412 34 567", "NO"], ["+352 26 20 1", "LU"],
  ["+420 2 1234 5678", "CZ"], ["+40 21 123 4567", "RO"],
  ["01 53460 2215", "AT"], ["0664 8213907", "AT"], ["0512 507 1234", "AT"],
];
for (const [num, cc] of PHONES) {
  test(`phone detected: ${num}`, () => {
    const got = of(`Tel: ${num} erreichbar.`, cc, EntityType.PHONE);
    assert.ok(got.length > 0, `${num} not detected`);
    assert.ok(got[0].replace(/\s/g, "").includes(num.replace(/\s/g, "")), `${num} not whole: got ${got[0]}`);
  });
}
test("foreign phone detected under another country", () =>
  assert.ok(of("Kontakt: +32 498 22 67 31", "AT", EntityType.PHONE).length > 0));
test("short numeric fragment is not a phone", () =>
  assert.deepEqual(of("Zimmer +43 12", "AT", EntityType.PHONE), []));
test("date fragment is not an AT phone", () =>
  assert.deepEqual(of("Termin am 01 2025 vereinbart", "AT", EntityType.PHONE), []));
test("validateE164 bounds", () => {
  assert.equal(validateE164("+3161234567"), true);
  assert.equal(validateE164("+431234"), false);
  assert.equal(validateE164("+43 664 8213 907 1234 5678"), false);
  assert.equal(validateE164("0664 8213907"), false);
  assert.equal(validateE164("+43 (0)664 8213907"), true);
});

// ── BUG 4: IBANs are self-identifying ──────────────────────────────────

const IBANS: Array<[string, string]> = [
  ["BE68 5390 0754 7034", "AT"], ["NL91 ABNA 0417 1643 00", "AT"],
  ["DE89 3704 0044 0532 0130 00", "BE"], ["FR76 3000 6000 0112 3456 7890 189", "DE"],
  ["AT61 1904 3002 3457 3201", "NL"], ["CH93 0076 2011 6238 5295 7", "FR"],
  ["GB33 BUKB 2020 1555 5555 55", "IE"], ["IE29 AIBK 9311 5212 3456 78", "UK"],
  ["ES91 2100 0418 4502 0005 1332", "PT"], ["PT50 0002 0123 1234 5678 9015 4", "ES"],
  ["LU28 0019 4006 4475 0000", "BE"], ["DK50 0040 0440 1162 43", "SE"],
  ["NO93 8601 1117 947", "DK"], ["FI21 1234 5600 0007 85", "NO"],
  ["SE45 5000 0000 0583 9825 7466", "FI"], ["PL61 1090 1014 0000 0712 1981 2874", "CZ"],
];
for (const [iban, cc] of IBANS) {
  test(`IBAN detected under countries=[${cc}]: ${iban.slice(0, 12)}`, () =>
    assert.deepEqual(of(`Betaling naar ${iban} uitgevoerd.`, cc, EntityType.BANK_ACCOUNT), [iban]));
}
test("IBAN detected with no country requested", () =>
  assert.deepEqual(of("Payment to BE68 5390 0754 7034 please.", null, EntityType.BANK_ACCOUNT), ["BE68 5390 0754 7034"]));
test("IBAN does not absorb a following uppercase word", () =>
  assert.deepEqual(of("IBAN BE68 5390 0754 7034 KBC BRUSSEL", "AT", EntityType.BANK_ACCOUNT), ["BE68 5390 0754 7034"]));
test("invalid checksum IBAN is rejected", () =>
  assert.deepEqual(of("Rekening BE68 5390 0754 7035 hier.", "AT", EntityType.BANK_ACCOUNT), []));
test("validateIban length table", () => {
  assert.equal(validateIban("NO93 8601 1117 947"), true);
  assert.equal(validateIban("BE68 5390 0754 70345"), false);
});

// ── BUG 5: country codes ───────────────────────────────────────────────

test("GB and UK are equivalent", () => {
  const t = "NHS Number: 943 476 5919, postcode SW1A 1AA";
  assert.equal(sdk.redact(t, { countries: ["GB"] }).redactedText,
               sdk.redact(t, { countries: ["UK"] }).redactedText);
});
test("GB loads the UK patterns, not just SHARED", () =>
  assert.ok(of("NHS Number: 943 476 5919", "GB", EntityType.HEALTH_INSURANCE).length > 0));
test("GR and EL are equivalent", () =>
  assert.equal(resolveCountryCode("GR"), resolveCountryCode("EL")));
test("codes are normalised", () => {
  for (const c of ["GB", "gb", " GB ", "Gb"]) assert.equal(resolveCountryCode(c), "UK");
});
test("unknown code does not throw and keeps shared patterns", () => {
  const r = sdk.redact("Call +44 7911 123456, mail a@b.com, IBAN BE68 5390 0754 7034", { countries: ["ZZ"] });
  const types = new Set(r.detections.map(d => d.entityType));
  for (const t of [EntityType.PHONE, EntityType.EMAIL, EntityType.BANK_ACCOUNT]) assert.ok(types.has(t), `missing ${t}`);
});
test("resolveCountryCode returns null for unknown", () =>
  assert.equal(resolveCountryCode("ZZ"), null));

// ── BUG 6: canonical type names ────────────────────────────────────────

test("BANK_ACCOUNT is the emitted name", () => {
  const r = sdk.redact("Rekening: BE68 5390 0754 7034", { countries: ["BE"] });
  assert.equal(r.detections[0].entityType, "BANK_ACCOUNT");
});
test("placeholder uses the canonical name", () =>
  assert.equal(sdk.redact("Rekening: BE68 5390 0754 7034", { countries: ["BE"] }).redactedText,
               "Rekening: [BANK_ACCOUNT]"));
test("EntityType.IBAN is an alias of BANK_ACCOUNT", () =>
  assert.equal(EntityType.IBAN, EntityType.BANK_ACCOUNT));
test("legacy alias map is published", () =>
  assert.equal(LEGACY_TYPE_ALIASES["IBAN"], "BANK_ACCOUNT"));
test("no emitted type name is a legacy alias", () => {
  const emitted = new Set(Object.values(EntityType));
  for (const legacy of Object.keys(LEGACY_TYPE_ALIASES)) assert.ok(!emitted.has(legacy as EntityType));
});

// ── Known-issue fixes (0.3.0) ──────────────────────────────────────────

const COUNTRY_PREFIXED: Array<[string, string, string[]]> = [
  ["Anschrift: A-1010 Wien", "AT", ["1010"]],
  ["Adres: B-2000 Antwerpen", "BE", ["2000"]],
  ["Anschrift: D-10115 Berlin", "DE", ["10115"]],
];
for (const [text, cc, expected] of COUNTRY_PREFIXED) {
  test(`country-prefixed postal is not a subtraction: ${text.slice(0, 28)}`, () =>
    assert.deepEqual(of(text, cc, EntityType.POSTAL_CODE), expected));
}
test("maths context still suppresses a postal code", () =>
  assert.deepEqual(of("Ergebnis = 1010 Punkte", "AT", EntityType.POSTAL_CODE), []));

test("residence phrasing counts as postal context (nl)", () =>
  assert.deepEqual(of("De betrokkene is wonende te 2000 Antwerpen.", "BE", EntityType.POSTAL_CODE), ["2000"]));
test("residence phrasing counts as postal context (fr)", () =>
  assert.deepEqual(of("Le titulaire est domicilié à 1000 Bruxelles.", "BE", EntityType.POSTAL_CODE), ["1000"]));

// JavaScript's \w and \b are ASCII-only; these failed before 0.3.0.
const UNICODE_EMAILS: Array<[string, string]> = [
  ["Mail: petras_ž@example.com", "petras_ž@example.com"],
  ["Contact: józef.wiśniewski@poczta.pl", "józef.wiśniewski@poczta.pl"],
  ["Mail: αλέξης@example.gr", "αλέξης@example.gr"],
  ["Mail: jan@test.nl", "jan@test.nl"],
];
for (const [text, expected] of UNICODE_EMAILS) {
  test(`unicode email local part: ${expected}`, () =>
    assert.deepEqual(of(text, "NL", EntityType.EMAIL), [expected]));
}
test("unicode social handle", () =>
  assert.deepEqual(of("Handle: @žilvinas", "NL", EntityType.SOCIAL_HANDLE), ["@žilvinas"]));
test("email is not misread as a social handle", () => {
  const types = new Set(sdk.redact("Contact: petras_ž@simnet.is", { countries: ["NL"] }).detections.map(d => d.entityType));
  assert.ok(types.has(EntityType.EMAIL));
  assert.ok(!types.has(EntityType.SOCIAL_HANDLE));
});

// ── Cue table: the gates, mirroring tests/test_cues.py ─────────────────
//
// The shared vectors already cover the outcomes in both SDKs. What is asserted
// here is the machinery underneath, and above all the boundary construct: a
// JavaScript `\b` cannot match before a Greek letter, so a table written with
// `\b` would leave every non-Latin cue dead in this SDK while the Python suite
// stayed green. That is exactly the kind of divergence these tests exist for.

test("cue touching the span is read", () =>
  assert.equal(cuedType("ΑΦΜ: 147382965", 5), EntityType.TAX_ID));
test("cue beyond the window is not", () => {
  const text = "ΑΦΜ:" + " ".repeat(CUE_WINDOW + 1) + "147382965";
  assert.equal(cuedType(text, text.length - 9), null);
});
test("one qualifier word is allowed", () =>
  assert.equal(cuedType("ΑΦΜ εταιρειας: 998765432", 15), EntityType.TAX_ID));
test("a whole phrase between label and value is not", () =>
  assert.equal(cuedType("ΑΦΜ van de klant: 147382965", 18), null));
test("non-Latin labels are reachable in JavaScript", () => {
  assert.equal(cuedType("Αρ. Ταυτότητας: 1", 16), EntityType.NATIONAL_ID);
  assert.equal(cuedType("IČO: 1", 5), EntityType.CHAMBER_OF_COMMERCE);
});
test("no cue pattern uses a bare word boundary", () => {
  for (const [entityType, pattern] of CUES) {
    assert.ok(!pattern.source.includes("\\b"),
      `${entityType} uses \\b, which is ASCII-only here and would diverge from Python`);
  }
});
test("label at the tail of a word is not a cue", () =>
  assert.notEqual(cuedType("tālrunis 24329456", 9), EntityType.NATIONAL_ID));
test("iva inside Privat is not a VAT label", () =>
  assert.notEqual(cuedType("Privat: 12345678", 8), EntityType.VAT));

test("the re-typing gate admits a structured target", () =>
  assert.equal(retypedBy("IČO: 08234567", 5, EntityType.PHONE),
               EntityType.CHAMBER_OF_COMMERCE));
test("nothing is ever relabelled to PHONE", () =>
  assert.equal(retypedBy("Tel: 1006", 5, EntityType.POSTAL_CODE), null));
test("an email behind a VAT label stays an email", () =>
  assert.deepEqual(of("BTW: klant@voorbeeld.nl", "NL", EntityType.EMAIL),
                   ["klant@voorbeeld.nl"]));
test("a declined identifier the document labels is masked, not dropped", () => {
  const r = sdk.redact("Rijksregisternummer: 85.03.19-284.73", { countries: ["BE"] });
  assert.equal(r.redactedText, "Rijksregisternummer: [NATIONAL_ID]");
  assert.equal(r.detections[0].confidence, "low");
});
test("an unlabelled checksum failure is still declined", () =>
  assert.deepEqual(sdk.redact("Referentie 85.03.19-284.73", { countries: ["BE"] }).detections, []));

// --- The 1.0 entry point (mirrors tests/test_api_contract.py) ---

test("the entry point does not export the engine's internals", () => {
  // COUNTRY_CONFIGS was exported unfrozen: emptying it switched detection off
  // for every later EuRedact (rules-engine#159).
  for (const name of ["COUNTRY_CONFIGS", "getBicRegistry", "SEED_BIC6_PREFIXES"]) {
    assert.ok(!(name in api), name);
  }
  assert.equal(api.canonicalType(" iban "), "BANK_ACCOUNT");
  assert.equal(api.canonicalType("credential"), "SECRET");
  assert.equal(api.canonicalType("employee_id"), "EMPLOYEE_ID");
});

test("the placeholder formats are the documented ones", () => {
  // The README's Versioning section promises these three formats for 1.x
  // (rules-engine#168); test_api_contract.py holds the same.
  const text = "Mail jan@example.nl, BSN 111222333";
  assert.equal(new EuRedact().redact(text, { countries: ["NL"], cache: false }).redactedText,
    "Mail [EMAIL], BSN [NATIONAL_ID]");
  assert.match(new EuRedact().redact(text, { countries: ["NL"], cache: false, referentialIntegrity: true }).redactedText,
    /^Mail EMAIL_[1-9]\d*, BSN NATIONAL_ID_[1-9]\d*$/);
  assert.match(new EuRedact().redact(text, { countries: ["NL"], cache: false, tokenize: true }).redactedText,
    /^Mail EMAIL_[BCDFGHJKLMNPQRSTVWXZ2-9]{4}, BSN NATIONAL_ID_[BCDFGHJKLMNPQRSTVWXZ2-9]{4}$/);
});

// --- Referential integrity (mirrors tests/test_redact.py::TestRedactionOutput) ---

test("referential integrity numbers each distinct value", () => {
  const fresh = new EuRedact();
  const r = fresh.redact("Email: jan@example.com en piet@example.com", { countries: ["NL"], referentialIntegrity: true });
  assert.ok(r.redactedText.includes("EMAIL_1"));
  assert.ok(r.redactedText.includes("EMAIL_2"));
});
test("referential integrity is not served from a plain cache hit", () => {
  const fresh = new EuRedact();
  const text = "Email: jan@example.com en piet@example.com";
  const plain = fresh.redact(text, { countries: ["NL"] });
  const labelled = fresh.redact(text, { countries: ["NL"], referentialIntegrity: true });
  assert.equal(plain.redactedText, "Email: [EMAIL] en [EMAIL]");
  assert.ok(labelled.redactedText.includes("EMAIL_1"));
  assert.ok(labelled.redactedText.includes("EMAIL_2"));
});
test("referential integrity labels a value once however it is spelled", () => {
  // Since a detection's text is the document's (#150), the mapper keyed on it
  // gave two spellings of one value two labels (rules-engine#159).
  for (const [text, expected] of [
    ["Mail jose\u0301@x.be of jos\u00e9@x.be", "Mail EMAIL_1 of EMAIL_1"],
    ["Bel 0612345678 of \uff10\uff16\uff11\uff12\uff13\uff14\uff15\uff16\uff17\uff18", "Bel PHONE_1 of PHONE_1"],
  ]) {
    const r = new EuRedact().redact(text, { countries: ["NL"], referentialIntegrity: true, cache: false });
    assert.equal(r.redactedText, expected);
  }
});

// ── Cached results are the caller's own (rules-engine#150) ─────────────

test("mutating a cached result does not change the next one", () => {
  const sdk = new EuRedact();
  const first = sdk.redact("Mail piet@example.be", { countries: ["BE"] });
  first.detections.length = 0;
  const again = sdk.redact("Mail piet@example.be", { countries: ["BE"] });
  assert.deepEqual(again.detections.map(d => d.text), ["piet@example.be"]);
});

test("mutating a cached result's evidence does not change the next one", () => {
  // copy() left evidence and inferredCountries shared (rules-engine#159).
  const sdk = new EuRedact();
  const text = "IBAN BE71 0961 2345 6769";
  const first = sdk.redact(text);
  assert.ok(first.evidence.length > 0 && first.inferredCountries.length > 0);
  first.evidence.length = 0;
  first.inferredCountries.length = 0;
  const again = sdk.redact(text);
  assert.ok(again.evidence.length > 0);
  assert.ok(again.inferredCountries.length > 0);
});

test("an NFC spelling is not answered with the cached NFD result", () => {
  const sdk = new EuRedact();
  const nfd = "Ré: jan@example.be".normalize("NFD");
  const nfc = nfd.normalize("NFC");
  sdk.redact(nfd, { countries: ["BE"] });
  const r = sdk.redact(nfc, { countries: ["BE"] });
  assert.equal(r.redactedText, "Ré: [EMAIL]");
  assert.equal(nfc.slice(r.detections[0].start, r.detections[0].end), "jan@example.be");
});

test("a lone surrogate is not answered with another text's cached result", () => {
  // The key hashed UTF-8, which writes a lone surrogate as U+FFFD: "…\ud800"
  // got the cached result of "…\ufffd" (rules-engine#175).
  const sdk = new EuRedact();
  const a = sdk.redact("Tel 0612345678 \ufffd", { countries: ["NL"] });
  const b = sdk.redact("Tel 0612345678 \ud800", { countries: ["NL"] });
  assert.equal(a.redactedText, "Tel [PHONE] \ufffd");
  assert.equal(b.redactedText, "Tel [PHONE] \ud800");
  // The escape cannot be forged: U+FFFF and hex digits are a different entry.
  const c = sdk.redact("Tel 0612345678 \uffffd800", { countries: ["NL"] });
  assert.equal(c.redactedText, "Tel [PHONE] \uffffd800");
  // A well-formed pair is still one character, and a repeat is still a hit.
  assert.equal(sdk.redact("\u{1F600} 0612345678", { countries: ["NL"] }).redactedText, "\u{1F600} [PHONE]");
  const size = (sdk as unknown as { cache: { store: Map<string, unknown> } }).cache.store.size;
  sdk.redact("Tel 0612345678 \ud800", { countries: ["NL"] });
  assert.equal((sdk as unknown as { cache: { store: Map<string, unknown> } }).cache.store.size, size);
});

test("a new BIC registry is not answered from the cache", () => {
  const sdk = new EuRedact();
  // ABCD is no known bank, so without a label the code is left alone until a
  // registry vouches for it.
  assert.equal(sdk.redact("ABCDBEBB", { countries: ["BE"] }).redactedText, "ABCDBEBB");
  try {
    setBicRegistry(["ABCDBE"]);
    // A stale cache answer would still be the unmasked text.
    assert.equal(sdk.redact("ABCDBEBB", { countries: ["BE"] }).redactedText, "[BIC]");
    assert.equal((sdk as unknown as { cache: { store: Map<string, unknown> } }).cache.store.size, 2);
  } finally {
    setBicRegistry(null);
  }
});

// ── A custom pattern that can match empty text (rules-engine#151) ───────

test("an empty-matching custom pattern next to an emoji does not hang", () => {
  // Under the u flag lastIndex++ before an emoji snapped back to the start of
  // its surrogate pair, and the empty match repeated until the heap ran out.
  // A child process, so a regression fails here instead of hanging the suite.
  const script = [
    'import { EuRedact } from "./src/index.ts";',
    "const e = new EuRedact();",
    'e.addCustomPattern("ORDER_REF", "(?:ORD-)?\\\\d*");',
    'console.log(e.redact("order ORD-123 ok \u{1F44D}", { cache: false }).redactedText);',
  ].join("\n");
  const run = spawnSync(process.execPath, ["--import", "tsx", "--input-type=module", "-e", script],
    { encoding: "utf8", timeout: 20000, cwd: new URL("../..", import.meta.url).pathname });
  assert.equal(run.signal, null, "timed out");
  assert.equal(run.stdout.trim(), "order [ORDER_REF] ok \u{1F44D}");
});

// ── Linear in the text, whatever the text (rules-engine#307) ───────────

test("no text shape grows faster than linear", () => {
  // A run of mask characters, the Polish case reference on "AA-AA-..." and
  // the assigned SECRET value on "::::..." once grew much faster than the text
  // (150 "*" took seconds). Sweep one
  // short unit repeated, then an ending that makes the match fail, and hold the
  // fastest growing shapes to linear growth: eight times the text, never the square.
  // Mirrors euredact-python/tests/test_hostile_input.py. A child process, so a
  // hanging pattern fails here instead of stalling the suite.
  const script = String.raw`
    import { EuRedact } from "./src/index.ts";
    const e = new EuRedact();
    const product = (alphabet, k) => k === 0 ? [""] :
      product(alphabet, k - 1).flatMap(p => [...alphabet].map(c => p + c));
    const units = [...product("Aa1.-*•xX :/@é", 1), ...product("Aa1.-*•xX :/@é", 2),
                   ...product("A1.-*x ", 3)];
    const tails = ["", "1234", "!"];
    const took = (text, tries = 1) => {
      let best = Infinity;
      for (let i = 0; i < tries; i++) {
        const started = performance.now();
        e.redact(text, { countries: ["NL"], cache: false });
        best = Math.min(best, performance.now() - started);
      }
      return best / 1000;
    };
    const fill = (unit, n, tail) => unit.repeat(Math.floor(n / unit.length)) + tail;
    took("warm up 1234");
    // Every shape at two lengths, ranked by how much four times the text
    // costs: the slowest shapes are mostly heavy and linear, and hide a square.
    const shapes = units.flatMap(u => tails.map(t =>
      [took(fill(u, 3000, t)) / Math.max(took(fill(u, 750, t)), 0.0005), u, t]))
      .sort((a, b) => b[0] - a[0]).slice(0, 8);
    console.log(JSON.stringify(shapes.map(([, u, t]) =>
      [u, t, took(fill(u, 1500, t), 3), took(fill(u, 12000, t), 2)])));
  `;
  const run = spawnSync(process.execPath, ["--import", "tsx", "--input-type=module", "-e", script],
    { encoding: "utf8", timeout: 180000, cwd: new URL("../..", import.meta.url).pathname });
  assert.equal(run.signal, null, "timed out");
  assert.equal(run.status, 0, run.stderr);
  for (const [unit, tail, small, big] of JSON.parse(run.stdout) as [string, string, number, number][]) {
    const growth = big / Math.max(small, 0.002);
    // Linear is about 8 on any box; the patterns this was written for were
    // above 28, and a square would be 64.
    assert.ok(growth < 16, `${JSON.stringify(unit)} * n + ${JSON.stringify(tail)}: `
      + `${small.toFixed(3)} s at 1,500 characters, ${big.toFixed(3)} s at 12,000 (${growth.toFixed(0)}x)`);
  }
});


// ── Custom pattern validators (rules-engine#216) ───────────────────────

function ticketSdk(validator?: string | ((v: string) => boolean)): EuRedact {
  const e = new EuRedact();
  e.addCustomPattern("TICKET", String.raw`\b06\d{8}\b`, { validator });
  return e;
}

test("custom validator: a function filters matches", () => {
  const e = new EuRedact();
  e.addCustomPattern("POLICY_NO", String.raw`\bPOL-\d{9}\b`, { validator: (v) => v.endsWith("7") });
  assert.equal(e.redact("POL-123456787 and POL-123456780", { cache: false }).redactedText,
    "[POLICY_NO] and POL-123456780");
});

test("custom validator: a rejected match leaves its span to the built-in patterns", () => {
  const text = "Bel 0612345678 morgen.";
  assert.equal(ticketSdk().redact(text, { countries: ["NL"] }).redactedText, "Bel [TICKET] morgen.");
  assert.equal(ticketSdk(() => false).redact(text, { countries: ["NL"] }).redactedText, "Bel [PHONE] morgen.");
});

test("custom validator: it sees the matched text", () => {
  const seen: string[] = [];
  ticketSdk((v) => { seen.push(v); return true; }).redact("Bel 0612345678.", { cache: false });
  assert.deepEqual(seen, ["0612345678"]);
});

test("custom validator: a rejected match casts no failed span", () => {
  const e = new EuRedact();
  e.addCustomPattern("TELREF", String.raw`T:06\d{8}\b`, { validator: () => false });
  assert.equal(e.redact("Contact T:0612345678 today", { countries: ["NL"], cache: false }).redactedText,
    "Contact T:[PHONE] today");
});

test("custom validator: one that throws keeps the match and warns once", () => {
  const e = new EuRedact();
  e.addCustomPattern("BOOM", String.raw`\bBOOM-\d+\b`, { validator: () => { throw new Error("lookup down"); } });
  const warned: string[] = [];
  const original = console.warn;
  console.warn = (msg: string) => { warned.push(msg); };
  try {
    assert.equal(e.redact("BOOM-1 BOOM-2", { cache: false }).redactedText, "[BOOM] [BOOM]");
    e.redact("BOOM-3", { cache: false });
  } finally {
    console.warn = original;
  }
  assert.equal(warned.filter((w) => w.includes("BOOM")).length, 1);
});

test("custom validator: an unknown name or another type is refused", () => {
  assert.throws(() => new EuRedact().addCustomPattern("X", String.raw`\bX\d+\b`, { validator: "lunh" }),
    /unknown validator "lunh"/);
  assert.throws(() => new EuRedact().addCustomPattern("X", String.raw`\bX\d+\b`,
    { validator: 42 as unknown as string }), TypeError);
});

test("custom validator: the module-level helper takes the options", () => {
  assert.equal(api.addCustomPattern.length, 3);
});

test("custom pattern context: a nearby label gates the match (rules-engine#219)", () => {
  const e = new EuRedact();
  e.addCustomPattern("CLAIM_NO", String.raw`\b\d{8}\b`, { context: ["claim", "schadenummer"] });
  const r = (t: string) => e.redact(t, { countries: ["NL"], cache: false }).redactedText;
  assert.equal(r("Claim 20260417 is open."), "Claim [CLAIM_NO] is open.");
  assert.equal(r("Schadenummer: 20260417"), "Schadenummer: [CLAIM_NO]");
  assert.equal(r("claim_id,amount\n20260417,100"), "claim_id,amount\n[CLAIM_NO],100");
  assert.equal(r("Order 20260417 shipped."), "Order 20260417 shipped.");
});

test("custom pattern context: a bad context is refused", () => {
  for (const bad of ["claim", [""], [3]]) {
    assert.throws(() => new EuRedact().addCustomPattern("X", String.raw`\bX\d\b`, { context: bad as unknown as string[] }), TypeError);
  }
  assert.throws(() => new EuRedact().addCustomPattern("X", String.raw`\bX\d\b`, { context: [] }), /empty/);
});

test("custom patterns: listed in order, removed by name (rules-engine#223)", () => {
  const e = new EuRedact();
  e.addCustomPattern("CASE_REF", String.raw`CASE-\d{8}`);
  e.addCustomPattern("CASE_REF", String.raw`DOS-\d{6}`, { context: ["dossier"] });
  e.addCustomPattern("TICKET", String.raw`T\d{12}`, { validator: "luhn" });
  assert.deepEqual(e.customPatterns(), [
    { name: "CASE_REF", pattern: String.raw`CASE-\d{8}`, validator: null, context: null },
    { name: "CASE_REF", pattern: String.raw`DOS-\d{6}`, validator: null, context: ["dossier"] },
    { name: "TICKET", pattern: String.raw`T\d{12}`, validator: "luhn", context: null },
  ]);
  const text = "CASE-20260401 en dossier DOS-123456";
  assert.equal(e.redact(text).redactedText, "[CASE_REF] en dossier [CASE_REF]");
  assert.equal(e.removeCustomPattern("CASE_REF"), true);
  assert.equal(e.redact(text).redactedText, text);
  assert.equal(e.removeCustomPattern("CASE_REF"), false);
  assert.deepEqual(e.customPatterns().map((p) => p.name), ["TICKET"]);
  assert.throws(() => e.redact(text, { excludeTypes: ["CASE_REF"] }), /CASE_REF/);
  e.addCustomPattern("CASE_REF", String.raw`DOS-\d{6}`);
  assert.equal(e.redact(text).redactedText, "CASE-20260401 en dossier [CASE_REF]");
  assert.equal(typeof api.removeCustomPattern, "function");
  assert.equal(typeof api.customPatterns, "function");
});

// ── maskStyle, maskChar, replacement (rules-engine#218) ────────────────

const MDOC = "IBAN BE68 5390 0754 7034, mail jan@example.be, postcode 1000 Brussel.";

test("maskStyle: partial shows the last four of a long value only", () =>
  assert.equal(new EuRedact().redact(MDOC, { countries: ["BE"], maskStyle: "partial" }).redactedText,
    "IBAN **** **** **** 7034, mail ***@*****le.be, postcode **** Brussel."));
test("maskStyle: a replacement function gets the detection", () =>
  assert.equal(new EuRedact().redact(MDOC, { countries: ["BE"], replacement: (d) => `<${String(d.entityType).toLowerCase()}>` }).redactedText,
    "IBAN <bank_account>, mail <email>, postcode <postal_code> Brussel."));
test("maskStyle: the instance default and a per-call override", () => {
  const e = new EuRedact({ maskStyle: "mask", maskChar: "#" });
  assert.equal(e.redact("Bel 0470 12 34 56.", { countries: ["BE"] }).redactedText, "Bel #### ## ## ##.");
  assert.equal(e.redact("Bel 0470 12 34 56.", { countries: ["BE"], maskStyle: "label" }).redactedText, "Bel [PHONE].");
});
test("maskStyle: styles key the cache, a replacement function is never cached", () => {
  const e = new EuRedact();
  assert.ok(e.redact(MDOC, { countries: ["BE"] }).redactedText.startsWith("IBAN [BANK_ACCOUNT]"));
  assert.ok(e.redact(MDOC, { countries: ["BE"], maskStyle: "mask" }).redactedText.startsWith("IBAN ****"));
  assert.ok(e.redact(MDOC, { countries: ["BE"] }).redactedText.startsWith("IBAN [BANK_ACCOUNT]"));
  const calls: string[] = [];
  for (let i = 0; i < 2; i++) e.redact("Bel 0470 12 34 56.", { countries: ["BE"], replacement: (d) => { calls.push(d.text); return "X"; } });
  assert.deepEqual(calls, ["0470 12 34 56", "0470 12 34 56"]);
});
test("maskStyle: options the caller cannot have meant are refused", () => {
  const bad: Array<[Record<string, unknown>, ErrorConstructor]> = [
    [{ maskStyle: "stars" }, Error], [{ maskStyle: "mask", maskChar: "##" }, Error], [{ maskChar: "#" }, Error],
    [{ maskStyle: "mask", tokenize: true }, Error], [{ maskStyle: "partial", referentialIntegrity: true }, Error],
    [{ replacement: 3 }, TypeError], [{ replacement: () => 3 }, TypeError],
  ];
  for (const [o, err] of bad) assert.throws(() => new EuRedact().redact(MDOC, { countries: ["BE"], cache: false, ...o }), err);
});

// ── Pattern descriptions match the Python SDK's (rules-engine#222) ─────

test("every pattern's description matches conformance/pattern_descriptions.json", () => {
  const shared = JSON.parse(readFileSync(new URL("../../../conformance/pattern_descriptions.json", import.meta.url), "utf8"));
  const ours: Record<string, Record<string, string[]>> = {};
  for (const config of Object.values(COUNTRY_CONFIGS)) {
    for (const p of config.patterns) {
      ((ours[config.code] ??= {})[String(p.entityType)] ??= []).push(p.description);
    }
  }
  for (const types of Object.values(ours)) for (const t of Object.keys(types)) types[t].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  assert.deepEqual(ours, shared);
});

// ── Report ─────────────────────────────────────────────────────────────

console.log(`\n${passed} passed, ${failures.length} failed`);
if (failures.length > 0) {
  console.log("\nFAILURES:");
  for (const f of failures) console.log(`  - ${f}`);
  process.exit(1);
}
