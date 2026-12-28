import { EntityType, type CountryConfig, type PatternDef } from "../../types.js";
import { IBAN_LENGTHS } from "../validators.js";
import { MONTH_NAMES } from "../suppressors.js";

/** An assigned value: not opened by a quote or bracket, eight characters or
 *  more, not ended by punctuation or a closer (rules-engine#35, #126). */
// `\S{6}`, then closing punctuation runs of at most 64 each followed by a
// character that may end the value: `\S{6,}[^...]` read one way only
// (rules-engine#307).
const ASSIGNED = String.raw`[^\s"'\x60\[\]{}()<>„“”«»‚‘’]\S{6}(?:[.,;:!?)'"\]}\x60“”»‘’]{0,64}[^\s.,;:!?)'"\]}\x60“”»‘’])+`;
/** A quoted assigned value: exactly what the quotes hold (rules-engine#126). */
const QUOTED_ASSIGNED = ['"', "'", "\x60"].flatMap((q) => [" ", ""].map((gap) =>
  String.raw`(?<=[:=]` + gap + q + String.raw`)[^\s` + q + String.raw`]{8,}(?=` + q + ")")).join("|");

/** Day, month as a word, year ("4. März 1948"), behind a date label (rules-engine#115). */
function writtenDatePattern(): string {
  const names = new Set(MONTH_NAMES.split("|").filter(Boolean));
  for (const m of [...names]) names.add(m.charAt(0).toUpperCase() + m.slice(1));
  const months = [...names].sort((a, b) => b.length - a.length || (a < b ? -1 : a > b ? 1 : 0)).join("|");
  return String.raw`\b(?:0?[1-9]|[12][0-9]|3[01])\.?\s+(?:` + months + String.raw`)\.?\s+(?:19|20)\d{2}\b`;
}

/**
 * Build a country-independent IBAN pattern from the ISO 13616 length table.
 *
 * An IBAN carries its own country code and a mod-97 checksum, so it is
 * self-identifying and must never depend on the caller's `countries` setting —
 * a Belgian account in an Austrian file is still an account.
 *
 * Each alternative pins the *exact* character count for its country, which
 * stops the match absorbing a following word: without it, greedy matching
 * turns `BE68 5390 0754 7034 KBC` into one over-long candidate that fails
 * mod-97 and is lost entirely.
 */
function buildIbanPattern(): string {
  const alternatives = Object.entries(IBAN_LENGTHS)
    .sort(([a], [b]) => a.localeCompare(b))
    // Or a line break and its indentation between groups: a wrapped IBAN
    // ("PL61 1090 1014\n  0000 0712 1981 2874", rules-engine#138).
    .map(([code, length]) => `${code}\\d{2}(?:(?:[ \\-]|\\r?\\n[ \\t]*)?[A-Z0-9]){${length - 4}}`);
  return String.raw`\b(?:` + alternatives.join("|") + String.raw`)\b`;
}

const GENERIC_IBAN = buildIbanPattern();

/** What names a Unique Taxpayer Reference; delimited, since "utr" sits inside "Utrecht" (rules-engine#137). */
const UTR_LABELS = ["UTR:", "UTR ", "UTR-", "(UTR", "_utr", "utr_", "UTR number", "Unique Taxpayer Reference", "Unique Tax Reference", "taxpayer reference"];

/**
 * Helper to create a PatternDef with sensible defaults.
 */
function p(
  entityType: EntityType,
  pattern: string,
  validator: string | null = null,
  description: string = "",
  contextKeywords: string[] = [],
  requiresContext: boolean = false,
): PatternDef {
  return { entityType, pattern, validator, description, contextKeywords, requiresContext };
}

// ---------------------------------------------------------------------------
// Secret context keywords (consolidated, reused across SECRET patterns)
// ---------------------------------------------------------------------------

/**
 * Words that name a travel document, in the official languages of the 31
 * countries this engine covers, plus English.
 *
 * Shared by every passport pattern. Before this existed each country kept its
 * own list, so a passport was only recognised when its shape and its label
 * came from the same country: `Reisepass: CA1234567` was missed because the
 * German pattern rejects that alphabet while the Dutch pattern, whose shape
 * fits, had never heard of "Reisepass" (issue rules-engine#23).
 *
 * The bare Scandinavian "pass", Finnish "passi" and Latvian "pase" are
 * omitted deliberately: context matching is substring, not word-boundary, so
 * they fire inside "password", "passenger", "passive" and "phase". Only the
 * compound forms are listed. Mirrors PASSPORT_CONTEXT in Python.
 */
const PASSPORT_CONTEXT = [
  "passport", "passport no", "passport number", "travel document",
  "reisepass", "passnummer", "reisepassnummer", "reisepass-nr", "pass nr",
  "reisedokument",
  "paspoort", "paspoortnummer", "reisdocument", "identiteitsbewijs",
  "passeport", "numéro de passeport", "document de voyage",
  "passaporto", "numero di passaporto", "documento di viaggio",
  "pasaporte", "número de pasaporte", "documento de viaje",
  "passaporte", "número do passaporte",
  "passnr", "passets nummer", "passin numero", "passinumero",
  "pasnummer", "pas nr", "pas-nr",
  "passet nr", "passets nr", "pas, nr",
  "passi number", "passinumber",
  "vegabréf", "vegabréfsnúmer",
  "paso numeris", "pases numurs",
  "paszport", "numer paszportu", "cestovní pas", "číslo pasu",
  "cestovný pas", "potni list", "številka potnega lista",
  "putovnica", "broj putovnice",
  "útlevél", "útlevélszám", "pașaport", "numărul pașaportului",
  "паспорт", "номер на паспорт", "διαβατήριο",
  "αριθμός διαβατηρίου", "passaport",
];

const SECRET_CONTEXT = [
  // English
  "key", "token", "secret", "password", "credential",
  "api_key", "apikey", "api-key", "auth", "bearer",
  "aws_secret_access_key", "access_key", "private_key",
  "AES_KEY", "ENCRYPTION_KEY", "SIGNING_KEY",
  "ACCOUNT_SID", "AUTH_TOKEN", "TWILIO",
  "RAILS_SECRET", "SECRET_KEY_BASE", "DATABASE_URL",
  "NPM_TOKEN", "DIGITALOCEAN", "GOOGLE_API",
  "DB_PASS", "DB_PASSWORD", "DATASOURCE_PASSWORD",
  "JWT_SIGNING", "passwd", "DISCORD_TOKEN",
  // Dutch
  "wachtwoord", "sleutel", "geheim",
  // French
  "mot de passe", "mot_de_passe", "clé", "jeton",
  // German
  "Passwort", "Kennwort", "Schlüssel", "Geheimnis",
  // Italian
  "chiave", "segreto",
  // Spanish
  "contraseña", "clave",
  // Portuguese
  "senha", "chave",
  // Polish
  "hasło", "klucz",
  // Czech/Slovak
  "heslo", "kľúč",
  // Hungarian
  "jelszó", "kulcs",
  // Romanian
  "parola",
  // Nordic
  "lösenord", "nøkkel", "nyckel", "avain", "lykill",
  // Greek
  "κωδικός",
];

// ---------------------------------------------------------------------------
// DOB context keywords (reused across SHARED patterns)
// ---------------------------------------------------------------------------

// Every way the documents this engine sees introduce a date of birth.
//
// DOB recall was 62.8% -- 33,441 unmasked birth dates -- because this covered
// seven languages of thirty-one. Eleven countries scored exactly 100% (the
// listed languages) while twenty sat at 42-51%, which is what proved it was
// coverage rather than capability (rules-engine#38).
//
// Matching is substring, not word-boundary, so every entry was screened against
// the 29.2-million-character corpus for occurrences inside a longer word. Two
// were rejected: `fædd` lives inside `fæddur`, and `born` was found inside
// `gabornagy` and `gabornemeth` -- Hungarian names as e-mail local parts -- so
// `"born "` with the trailing space is listed instead.
//
// DOB_CONTEXT is gone: it was a second, shorter copy missing `nato il`,
// `nascido`, `geburtstag` and more, so ISO dates were gated on fewer keywords
// than DD/MM/YYYY ones for no stated reason.
const DOB_CONTEXT = [
  // Germanic / Romance -- the original set, kept verbatim.
  "geboren", "geboortedatum", "date de naissance", "né le", "née le",
  "né(e) le", "nee le", "nee(e) le", "date of birth", "DOB",
  "Geburtsdatum", "geboren am", "geboren op", "nascido", "nacido",
  "data di nascita", "nato il", "nata il", "geb.", "geb.datum", "geb ",
  "birth date", "birthday", "naissance", "geboorte", "geburtstag",
  // English and Italian forms the list was missing.
  "born ", "d.o.b", "nato/a il",
  // Nordic.
  "født", "fødselsdato", "född", "födelsedatum",
  "syntynyt", "syntymäaika", "fæddur", "fæðingardagur",
  // Greek -- Greece and Cyprus.
  "γεννηθείς", "γεννήθηκε", "ημερομηνία γέννησης",
  // West Slavic.
  "urodzony", "urodzona", "data urodzenia",
  "ur.",
  "narozen", "datum narození", "narodený", "dátum narodenia",
  // Hungarian, Romanian, Bulgarian.
  "született", "születési", "născut", "născută", "data nașterii",
  "роден", "родена", "дата на раждане",
  // South Slavic.
  "rođen", "rođena", "datum rođenja", "rojen", "rojena", "datum rojstva",
  // Baltic.
  "sündinud", "sünniaeg", "dzimis", "dzimusi", "dzimšanas datums",
  "gimęs", "gimusi", "gimimo data",
  // Maltese, Irish, Turkish (Cyprus).
  "twieled", "twieldet", "data tat-twelid",
  "rugadh", "dáta breithe", "doğum tarihi",
];

const DATE_OF_DEATH_CONTEXT = [
  "overleden", "overlijdensdatum", "date de décès", "décédé le",
  "date of death", "Sterbedatum", "verstorben am", "gestorven",
  "death date", "died on", "mort le", "décès",
  "datum van overlijden", "décédée le", "Sterbetag",
];

// ---------------------------------------------------------------------------
// Country configurations
// ---------------------------------------------------------------------------

const SHARED: CountryConfig = {
  code: "SHARED",
  name: "Shared EU Patterns",
  patterns: [
    // JavaScript's \w and \b are ASCII-only, so the Python engine's \w (which
    // is Unicode-aware) matched local parts like "petras_ž@..." while this one
    // did not. \p{L}\p{N} with the `u` flag restores parity; the leading guard
    // is a Unicode-safe word boundary.
    // The apostrophe is allowed only between word characters: it belongs in a
    // local part, but putting it in the class would let the match absorb a
    // quote from the surrounding text, while leaving it out made
    // `johno'neill@outlook.ie` mask as `johno'[EMAIL]` (issue rules-engine#10).
    // The second lookbehind refuses to start a match after `<word-char>'`,
    // which is a match already in progress; without it every apostrophe was a
    // fresh start offset and the scan went quadratic. Mirrors Python.
    p(EntityType.EMAIL, String.raw`(?<![\p{L}\p{N}._%+\-])(?<![\p{L}\p{N}._%+\-]')[\p{L}\p{N}._%+\-]+(?:'[\p{L}\p{N}._%+\-]+)*@(?:[\p{L}\p{N}_\-]+\.)+[a-zA-Z]{2,}(?![\p{L}\p{N}_])`, null, "Email address (RFC 5322 simplified)"),
    // IBAN (any country) — structure + mod-97 only. Country-specific IBAN
    // patterns still exist and win on identical spans; this one guarantees an
    // IBAN is never missed just because its country was not requested.
    p(EntityType.BANK_ACCOUNT, GENERIC_IBAN, "iban", "IBAN — any country (ISO 13616, mod-97 validated)"),
    // International phone (E.164, any country). Runs alongside the per-country
    // patterns, which each hard-code a single grouping and miss the rest:
    // "+43 664 8213 907" was invisible to the Austrian pattern, which expects
    // an unbroken subscriber number. A leading "+" is self-identifying, so
    // this is deliberately not country-gated.
    // Parentheses are matched as a pair inside one group: `\(?...\)?` let the
    // closing parenthesis of the surrounding text join the number, so
    // "Call (+32 475 12 34 56) today." also masked the ")" (issue
    // rules-engine#3). Mirrors the Python pattern character for character.
    p(EntityType.PHONE, String.raw`\+\d{1,3}(?:[\s\-/]?(?:\(\d{1,4}\)|\d{1,4})){2,7}`, "e164", "International phone number (E.164) — any country"),
    // Passport (any country). The per-country patterns cover BE, DE, FR and NL
    // only; the other 26 had none. Same argument as the E.164 phone rule: one
    // country-independent shape, with the label carrying the precision.
    // Shapes from the project canon (prompts/pii_definitions.md, PASSPORT):
    // EU is 1-2 letters + 7 digits, UK is 9 digits optionally GBR-prefixed.
    // The canon's position is that the EU converged on one shape, so national
    // regexes would contradict it as well as being unverifiable. An earlier
    // draft required a leading letter and missed all-numeric passports, the
    // UK's own format among them; requiring exactly nine digits for the
    // numeric form rejects eight-digit dates on shape (issue rules-engine#23).
    p(EntityType.PASSPORT, String.raw`\b(?:GBR\d{9}|[A-Z]{1,2}\d{7}|\d{9})\b`, null, "Passport number — any country, label-gated", PASSPORT_CONTEXT, true),
    p(EntityType.BIC, String.raw`\b[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?\b`, "bic", "BIC/SWIFT code (8 or 11 characters)"),
    // Space-separated form: "RZBA AT WW", "NICA BE BB". Written as a separate
    // pattern requiring a space between *every* group, rather than making the
    // spaces optional above — optional spaces would let "GEBABEBB KBC" match
    // as one 11-character code and claim the following word. Only a literal
    // space is allowed, so a match cannot span a line break.
    p(EntityType.BIC, String.raw`\b[A-Z]{4} [A-Z]{2} [A-Z0-9]{2}(?: [A-Z0-9]{3})?\b`, "bic", "BIC/SWIFT code (space-separated groups)"),
    // Discover, Mastercard's 2-series and an Amex printed 4-4-4-3 (rules-engine#213).
    // Mastercard's 2-series only in its printed groups: compact, it is also every
    // reference starting with a 2023-2027 YYMMDD date (rules-engine#237).
    p(EntityType.CREDIT_CARD, String.raw`\b(?:4[0-9]{3}[\s\-]?[0-9]{4}[\s\-]?[0-9]{4}[\s\-]?[0-9]{4}|5[1-5][0-9]{2}[\s\-]?[0-9]{4}[\s\-]?[0-9]{4}[\s\-]?[0-9]{4}|2(?:22[1-9]|2[3-9][0-9]|[3-6][0-9]{2}|7[01][0-9]|720)[\s\-][0-9]{4}[\s\-][0-9]{4}[\s\-][0-9]{4}|6(?:011|4[4-9][0-9]|5[0-9]{2})[\s\-]?[0-9]{4}[\s\-]?[0-9]{4}[\s\-]?[0-9]{4}|3[47][0-9]{2}[\s\-]?[0-9]{6}[\s\-]?[0-9]{5}|3[47][0-9]{2}[\s\-][0-9]{4}[\s\-][0-9]{4}[\s\-][0-9]{3})\b`, "luhn", "Credit card number (Visa, Mastercard, Amex, Discover) with Luhn"),
    p(EntityType.VIN, String.raw`\b[A-HJ-NPR-Z0-9]{17}\b`, "vin", "Vehicle Identification Number (ISO 3779)"),
    // Behind its label: any case, or in its three sections 3-6-8 (rules-engine#110).
    p(EntityType.VIN, String.raw`\b[A-HJ-NPR-Za-hj-npr-z0-9]{13}\d{4}\b`, "vin", "VIN — any case, behind its label", ["VIN", "FIN:", "FIN-Nr", "FIN-Nummer", "Fahrgestellnummer", "Fahrzeug-Identifizierungsnummer", "Fahrzeugidentifizierungsnummer", "châssis", "chassis", "chassisnummer", "chasisnummer", "numéro de série", "vehicle identification", "numero di telaio", "telaio", "bastidor", "número de bastidor", "VIN-code", "VIN-kod"], true),
    p(EntityType.VIN, String.raw`\b[A-HJ-NPR-Za-hj-npr-z0-9]{3}[\s\-][A-HJ-NPR-Za-hj-npr-z0-9]{6}[\s\-][A-HJ-NPR-Za-hj-npr-z0-9]{4}\d{4}\b`, "vin", "VIN — in sections (3-6-8), behind its label", ["VIN", "FIN:", "FIN-Nr", "FIN-Nummer", "Fahrgestellnummer", "Fahrzeug-Identifizierungsnummer", "Fahrzeugidentifizierungsnummer", "châssis", "chassis", "chassisnummer", "chasisnummer", "numéro de série", "vehicle identification", "numero di telaio", "telaio", "bastidor", "número de bastidor", "VIN-code", "VIN-kod"], true),
    p(EntityType.IP_ADDRESS, String.raw`\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b`, null, "IPv4 address"),
    // Branch order is load-bearing: alternation is leftmost-first, not
    // longest-match, so the form that consumes most is tried first, and the
    // IPv4-embedded branches lead because every group of a dotted quad is
    // also valid hex. `\b` is the wrong anchor around ":" (a non-word
    // character), which is why `::1` and `2001:db8::` were not detected at
    // all. A bare "::" is deliberately not matched. Mirrors the Python
    // pattern character for character -- see the comment there
    // (issue rules-engine#5).
    p(EntityType.IPV6_ADDRESS, String.raw`(?<![0-9A-Za-z_:.])(?:(?:[0-9A-Fa-f]{1,4}:){6}(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])|(?:[0-9A-Fa-f]{1,4}:){1,5}:(?:[0-9A-Fa-f]{1,4}:)*(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])|::(?:[0-9A-Fa-f]{1,4}:)*(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])|(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,7}(?::[0-9A-Fa-f]{1,4}){1,7}|(?:[0-9A-Fa-f]{1,4}:){1,7}:|:(?::[0-9A-Fa-f]{1,4}){1,7})(?:%[0-9A-Za-z][0-9A-Za-z._-]*)?(?![0-9A-Za-z_:])`, null, "IPv6 address, including RFC 4291 zero-compression, IPv4-embedded and zone-index forms"),
    p(EntityType.MAC_ADDRESS, String.raw`\b(?:[0-9a-fA-F]{2}[:\-]){5}[0-9a-fA-F]{2}\b`, null, "MAC address (colon or dash separated)"),
    p(EntityType.MAC_ADDRESS, String.raw`\b[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\b`, null, "MAC address (Cisco dot notation)"),
    p(EntityType.IMEI, String.raw`\b\d{15}\b`, "imei", "IMEI — 15 digits with Luhn check"),
    p(EntityType.IMEI, String.raw`\b\d{2}[\-\s]\d{6}[\-\s]\d{6}[\-\s]\d\b`, "imei", "IMEI — formatted with separators"),
    // Behind "IMEI": 14 digits, the 16-digit IMEISV, or 15 with a failed check (rules-engine#110).
    p(EntityType.IMEI, String.raw`\b\d{14,16}\b`, null, "IMEI / IMEISV — 14-16 digits, behind its label", ["IMEI"], true),
    p(EntityType.GPS_COORDINATES, String.raw`-?(?:[1-8]?\d(?:\.\d{4,})|90(?:\.0{4,}))\s*[,;/]\s*-?(?:1[0-7]\d(?:\.\d{4,})|180(?:\.0{4,})|\d{1,2}(?:\.\d{4,}))`, null, "GPS coordinates — decimal degrees (lat, lon) with 4+ decimals"),
    p(EntityType.UUID, String.raw`\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-5][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}\b`, null, "UUID (RFC 4122, versions 1-5)"),
    // The trailing boundary is Python's Unicode \b after a word character; JS's
    // \b is ASCII, so "@José" was cut to "[SOCIAL_HANDLE]é" and "@Ελένη" missed (rules-engine#151).
    p(EntityType.SOCIAL_HANDLE, String.raw`(?<![\p{L}\p{N}_])@\p{L}[\p{L}\p{N}_.]{1,29}(?<=[\p{L}\p{N}_])(?![\p{L}\p{N}_])`, null, "Social media handle (@username)"),
    // --- Secret / API Key (known prefixes — always active) ---
    p(EntityType.SECRET, String.raw`\bAKIA[A-Z0-9]{16}\b`, null, "AWS Access Key ID"),
    p(EntityType.SECRET, String.raw`\bgh[poas]_[a-zA-Z0-9]{36,}\b`, null, "GitHub token (PAT, OAuth, app, server)"),
    p(EntityType.SECRET, String.raw`\bgithub_pat_[a-zA-Z0-9_]{22,}\b`, null, "GitHub fine-grained personal access token"),
    p(EntityType.SECRET, String.raw`\bgl[a-z]t-[a-zA-Z0-9_\-]{20,}\b`, null, "GitLab token"),
    p(EntityType.SECRET, String.raw`\bglpat-[a-zA-Z0-9_\-]{20,}\b`, null, "GitLab PAT"),
    p(EntityType.SECRET, String.raw`\b[sp]k_(?:live|test)_[a-zA-Z0-9]{24,}\b`, null, "Stripe secret or publishable key"),
    p(EntityType.SECRET, String.raw`\bsk-(?:ant-)?[a-zA-Z0-9\-_]{20,}\b`, null, "OpenAI / Anthropic API key"),
    p(EntityType.SECRET, String.raw`\bxox[bpas]-\d[\d\-]{10,}`, null, "Slack numeric token"),
    p(EntityType.SECRET, String.raw`\bxox[bpas]-[a-zA-Z0-9\-]{10,}`, null, "Slack token"),
    p(EntityType.SECRET, String.raw`\beyJ[a-zA-Z0-9_\-]+\.[a-zA-Z0-9_\-]+\.[a-zA-Z0-9_\-]+\b`, null, "JWT token (3-part base64url)"),
    p(EntityType.SECRET, String.raw`\bSG\.[a-zA-Z0-9_\-]{22}\.[a-zA-Z0-9_\-]{43}\b`, null, "SendGrid API key"),
    p(EntityType.SECRET, String.raw`\bhvs\.[a-zA-Z0-9_\-]{20,}\b`, null, "Vault token"),
    p(EntityType.SECRET, String.raw`\bkey-[a-f0-9]{20,}\b`, null, "Mailgun key"),
    p(EntityType.SECRET, String.raw`\bnpm_[a-zA-Z0-9]{36,}\b`, null, "npm token"),
    p(EntityType.SECRET, String.raw`\bAIza[a-zA-Z0-9_\-]{35}\b`, null, "Google API key"),
    p(EntityType.SECRET, String.raw`\bdop_v1_[a-f0-9]{64}\b`, null, "DigitalOcean token"),
    p(EntityType.SECRET, String.raw`\bAC[a-f0-9]{32}\b`, null, "Twilio Account SID"),
    p(EntityType.SECRET, String.raw`\bxapp-\d[\d\-]{20,}`, null, "Slack app numeric token"),
    p(EntityType.SECRET, String.raw`\bxapp-[a-zA-Z0-9\-]{20,}`, null, "Slack app token"),
    p(EntityType.SECRET, String.raw`\bdapi[a-f0-9]{32,}\b`, null, "Databricks PAT"),
    // Discord bot token (3-segment base64 with numeric first segment)
    p(EntityType.SECRET, String.raw`\b[MN][A-Za-z0-9]{23,}\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27,}\b`, null, "Discord bot token"),
    // PEM private key headers
    p(EntityType.SECRET, String.raw`-----BEGIN\s(?:RSA\s)?PRIVATE\sKEY-----[\s\S]{0,16384}?-----END\s(?:RSA\s)?PRIVATE\sKEY-----`, null, "PEM private key"),
    // AWS Secret Access Key (40 chars, base64 with +/ after an AKIA line)
    p(EntityType.SECRET, String.raw`(?<=aws_secret_access_key\s{0,4}[:=]\s{0,4})[A-Za-z0-9+/]{40}`, null, "AWS Secret Access Key"),
    // --- Secret / API Key (connection strings with embedded credentials) ---
    // The tail stops at a quote (rules-engine#126).
    p(EntityType.SECRET, String.raw`(?:mongodb|mysql|postgres(?:ql)?|redis|amqp|rabbitmq):\/\/[^\s:]{1,256}:[^\s@]{1,256}@[^\s"'\x60]+`, null, "Connection string with embedded credentials"),
    // --- Secret / API Key (assignment-based: KEY=value or KEY: value) ---
    // The final character may not be sentence punctuation. `\S` does not stop
    // at a full stop, so "Reisepass: CA1234567." was claimed as the
    // ten-character span "CA1234567." -- a passport number plus the sentence's
    // period, masked as a credential because a "credentials" word sat within
    // the context window (rules-engine#35).
    // The value starts after an opening quote or bracket and ends before its
    // closer: `user = "svc_terraform"` was the span `"svc_terraform`
    // (rules-engine#126).
    // A quoted value is what the quotes hold, closing punctuation included.
    p(EntityType.SECRET, QUOTED_ASSIGNED + "|" + [String.raw`(?<=[:=] )`, String.raw`(?<=[:=])`, String.raw`(?<=[:=] ["'\x60\[{(])`, String.raw`(?<=[:=]["'\x60\[{(])`]
      .map((lb) => lb + ASSIGNED).join("|"), "high_entropy", "Assigned secret value", SECRET_CONTEXT, true),
    // --- Secret / API Key (entropy-based fallback for longer tokens) ---
    // Only the *trailing* \b is replaced. It could not match when the token run
    // ended on "-", "+" or "/", so the engine backtracked across two
    // overlapping quantified classes: an ordinary dashed rule line ("x-----...")
    // cost O(n^2), 8.3 s for 80 KB. The lookahead simply asserts the run is
    // over, which is what \b was there to express, and it cannot fail after a
    // maximal run — so there is nothing to backtrack into.
    //
    // The leading \b stays. A class lookbehind there widened the span leftwards
    // over any "/" in front, so an authorized_keys entry started "//...",
    // matched the protocol-relative URL shape in the endpoint suppressor, and
    // was dropped — leaving SSH key material in the clear. Base64 padding is
    // now inside the span instead of trailing outside it; that is the only
    // intended difference.
    p(EntityType.SECRET, String.raw`\b[A-Za-z0-9_\-+/]{24,}[A-Za-z0-9_\-+/=]*(?![A-Za-z0-9_\-+/=])`, "high_entropy", "High-entropy token near context keyword", SECRET_CONTEXT, true),
    p(EntityType.DOB, String.raw`\b(?:0[1-9]|[12][0-9]|3[01])[/.\-](?:0[1-9]|1[0-2])[/.\-](?:19|20)\d{2}\b`, null, "Date in DD/MM/YYYY format (EU standard) — requires context", DOB_CONTEXT, true),
    p(EntityType.DATE_OF_DEATH, String.raw`\b(?:0[1-9]|[12][0-9]|3[01])[/.\-](?:0[1-9]|1[0-2])[/.\-](?:19|20)\d{2}\b`, null, "Date of death — requires context", DATE_OF_DEATH_CONTEXT, true),
    // Written-month dates, behind the same labels (rules-engine#115).
    p(EntityType.DOB, writtenDatePattern(), null, "Date with a written month — requires context", DOB_CONTEXT, true),
    p(EntityType.DATE_OF_DEATH, writtenDatePattern(), null, "Date of death with a written month — requires context", DATE_OF_DEATH_CONTEXT, true),
    p(EntityType.DOB, String.raw`\b(?:19|20)\d{2}[/.\-](?:0[1-9]|1[0-2])[/.\-](?:0[1-9]|[12][0-9]|3[01])\b`, null, "Date in YYYY-MM-DD format (ISO) — requires context", DOB_CONTEXT, true),
  ],
};

const NL: CountryConfig = {
  code: "NL",
  name: "Netherlands",
  patterns: [
    // Healthcare-provider numbers, behind their label: no shape of their own, so without a pattern nothing claimed them, or a phone or a foreign checksum did (canon HEALTHCARE_PROVIDER; rules-engine#111).
    p(EntityType.HEALTHCARE_PROVIDER, String.raw`\b\d{8,11}\b`, null, "Dutch BIG-registratienummer — 8-11 digits", ["BIG-nummer", "BIG nummer", "BIG-registratie", "BIG registratie", "BIG-nr", "BIG nr", "BIG:"], true),
    p(EntityType.NATIONAL_ID, String.raw`\b[0-9]{9}\b`, "bsn", "BSN (Burgerservicenummer) — 9 digits with 11-proof check"),
    p(EntityType.NATIONAL_ID, String.raw`\b[0-9]{2,4}\.[0-9]{2,4}\.[0-9]{2,4}\b`, "bsn", "BSN formatted with dots"),
    p(EntityType.IBAN, String.raw`\bNL\d{2}\s?[A-Z]{4}\s?\d{4}\s?\d{4}\s?\d{2}\b`, "iban", "Dutch IBAN — NLxx BANK 0123456789"),
    p(EntityType.VAT, String.raw`\bNL[\s.]?\d{9}B\d{2}\b`, "vat_nl", "Dutch VAT number — NL + 9 digits + B + 2 digits"),
    p(EntityType.CHAMBER_OF_COMMERCE, String.raw`\b\d{8}\b`, "kvk", "Dutch KvK number — 8 digits", ["KvK", "Kamer van Koophandel", "kvk-nummer", "KVK-nummer", "handelsregister", "chamber of commerce"], true),
    p(EntityType.PHONE, String.raw`\b0[1-9]\d(?:\s-\s|[\s\-])?\d{3}[\s\-]?\d{4}\b`, null, "Dutch landline — 0xx xxx xxxx (3-digit area)"),
    p(EntityType.PHONE, String.raw`\b0[1-9]\d{2}[\s\-]?\d{6,7}\b`, null, "Dutch landline — 0xxx xxxxxxx (4-digit area)"),
    p(EntityType.PHONE, String.raw`\b06[\s\-]?\d{4}[\s\-]?\d{4}\b`, null, "Dutch mobile phone — 06 xxxx xxxx"),
    p(EntityType.PHONE, String.raw`\b06\d{8}\b`, null, "Dutch mobile phone — 06xxxxxxxx compact"),
    p(EntityType.PHONE, String.raw`\b06[\s\-]?\d{2}[\s\-]?\d{2}[\s\-]?\d{2}[\s\-]?\d{2}\b`, null, "Dutch mobile phone — 06 xx xx xx xx"),
    p(EntityType.PHONE, String.raw`\b0[1-9]\d{1,2}[\s\-]?\d{2,3}[\s\-]?\d{2}[\s\-]?\d{2}\b`, null, "Dutch landline — flexible separator pattern"),
    p(EntityType.PHONE, String.raw`\+31\s?[1-9]\d{0,2}[\s\-]?\d{3,4}[\s\-]?\d{3,4}\b`, null, "Dutch international phone — +31"),
    p(EntityType.PASSPORT, String.raw`\b[A-Z][A-Z0-9]{8}\b`, null, "Dutch passport — letter + 8 alphanumeric", PASSPORT_CONTEXT, true),
    p(EntityType.LICENSE_PLATE, String.raw`\b(?:[A-Z]{2}[\-\s]?\d{3}[\-\s]?[A-Z]|\d[\-\s]?[A-Z]{3}[\-\s]?\d{2}|\d{2}[\-\s]?[A-Z]{3}[\-\s]?\d|[A-Z]{2}[\-\s]?\d{2}[\-\s]?[A-Z]{2}|\d{2}[\-\s]?[A-Z]{2}[\-\s]?\d{2}|\d[\-\s]?[A-Z]{2}[\-\s]?\d{3})\b`, null, "Dutch license plate — various formats"),
    p(EntityType.POSTAL_CODE, String.raw`\b[1-9]\d{3}\s?(?!I[UE]\b)[A-Z]{2}\b`, null, "Dutch postal code — 4 digits + 2 letters"),
  ],
};

const BE: CountryConfig = {
  code: "BE",
  name: "Belgium",
  patterns: [
    p(EntityType.NATIONAL_ID, String.raw`\b\d{2}\.?\d{2}\.?\d{2}[\-.]?\d{3}\.?\d{2}\b`, "belgian_nn", "Belgian Rijksregisternummer — 11 digits with mod-97 check"),
    p(EntityType.IBAN, String.raw`\bBE\d{2}\s?\d{4}\s?\d{4}\s?\d{4}\b`, "iban", "Belgian IBAN — BE + 14 digits"),
    p(EntityType.VAT, String.raw`\bBE\s?0\d{3}\.?\d{3}\.?\d{3}\b`, "belgian_vat", "Belgian VAT / enterprise number — BE0XXX.XXX.XXX"),
    p(EntityType.CHAMBER_OF_COMMERCE, String.raw`\b0\d{3}\.?\d{3}\.?\d{3}\b`, null, "Belgian KBO/BCE enterprise number — 0XXX.XXX.XXX", ["KBO", "BCE", "ondernemingsnummer", "numéro d'entreprise", "enterprise number", "bedrijfsnummer", "Kruispuntbank", "Banque-Carrefour", "Banque Carrefour", "Ondernemingen", "Entreprises", "onder nummer"], true),
    p(EntityType.PHONE, String.raw`\b0[1-9]\d{0,2}[/\s.\-]?\d{2,3}[.\s\-]?\d{2,3}[.\s\-]?\d{2,3}\b`, null, "Belgian national phone number"),
    p(EntityType.PHONE, String.raw`\+32\s?\d{1,3}[\s.\-]?\d{2,3}[\s.\-]?\d{2}[\s.\-]?\d{2}`, null, "Belgian international phone number (+32)"),
    p(EntityType.PASSPORT, String.raw`\b[A-Z]{2}\d{6}\b`, null, "Belgian passport — 2 letters + 6 digits", PASSPORT_CONTEXT, true),
    p(EntityType.DRIVERS_LICENSE, String.raw`\b\d{10}\b`, null, "Belgian driving licence — 10 digits", ["rijbewijs", "permis de conduire", "driving licence", "driving license", "rijbewijsnummer"], true),
    p(EntityType.LICENSE_PLATE, String.raw`\b[12][\-\s]?[A-Z]{3}[\-\s]?\d{3}\b`, null, "Belgian license plate — 1-ABC-234 format"),
    p(EntityType.POSTAL_CODE, String.raw`\b[1-9]\d{3}\b`, null, "Belgian postal code — 4 digits (1000-9999)", ["postcode", "code postal", "postnummer", "postal code", "zip", "B-", "adres", "adresse", "wonende", "woonplaats", "domicile", "rue", "straat", "laan", "avenue", "boulevard", "plein", "steenweg", "chaussée", "domicilié", "gedomicilieerd", "Levering:", "siège"], true),
    p(EntityType.POSTAL_CODE, String.raw`(?<=, )[1-9]\d{3}(?= [A-Z])`, null, "Belgian postal code — in address structure (comma + city)"),
    p(EntityType.HEALTHCARE_PROVIDER, String.raw`\b\d{1}[\-.]?\d{5}[\-.]?\d{2}[\-.]?\d{3}\b`, null, "Belgian RIZIV/INAMI provider number", ["RIZIV", "INAMI", "arts", "médecin", "zorgverlener", "prestataire", "dokter", "doctor"], true),
  ],
};

const DE: CountryConfig = {
  code: "DE",
  name: "Germany",
  patterns: [
    // Healthcare-provider numbers, behind their label: no shape of their own, so without a pattern nothing claimed them, or a phone or a foreign checksum did (canon HEALTHCARE_PROVIDER; rules-engine#111).
    p(EntityType.HEALTHCARE_PROVIDER, String.raw`\b\d{9}\b`, null, "German LANR — 9 digits", ["LANR", "Lebenslange Arztnummer", "Arztnummer"], true),
    p(EntityType.HEALTHCARE_PROVIDER, String.raw`\b\d{9}\b`, null, "German BSNR — 9 digits", ["BSNR", "Betriebsstättennummer", "Betriebsstätten-Nr"], true),
    p(EntityType.TAX_ID, String.raw`\b[1-9]\d{10}\b`, "german_tax_id", "German Steuer-ID — 11 digits compact"),
    p(EntityType.TAX_ID, String.raw`\b[1-9]\d[\s.]?\d{3}[\s.]?\d{3}[\s.]?\d{3}\b`, "german_tax_id", "German Steuer-ID — 11 digits with spaces/dots"),
    p(EntityType.NATIONAL_ID, String.raw`\b[CFGHJKLMNPRTVWXYZ][0-9CFGHJKLMNPRTVWXYZ]{8}\d?\b`, null, "German Personalausweisnummer — 9 characters, ID-card alphabet, optional check digit", ["Personalausweis", "Personalausweisnummer", "Ausweis", "Ausweisnummer", "Ausweis-Nr", "identity card", "Identitätskarte", "Perso", "PA-Nummer"], true),
    p(EntityType.IBAN, String.raw`\bDE\d{2}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{2}\b`, "iban", "German IBAN — DE + 20 digits"),
    p(EntityType.VAT, String.raw`\bDE\s?\d{9}\b`, "vat_de", "German VAT — DE + 9 digits"),
    // Prefix may be set off by " / "; up to three trailing two-digit groups (rules-engine#51).
    p(EntityType.PHONE, String.raw`\b0[1-9]\d{1,4}(?:\s?[/\-]\s?|\s)?\d{3,8}\b(?:[ \-]\d{2}\b(?![.,/:\-]\d)){0,3}`, null, "German national phone number"),
    p(EntityType.PHONE, String.raw`\+49\s?\d{2,5}(?:\s?[/\-]\s?|\s)?\d{3,8}\b(?:[ \-]\d{2}\b(?![.,/:\-]\d)){0,3}`, null, "German international phone — +49"),
    p(EntityType.PASSPORT, String.raw`\b[CFGHJK][0-9CFGHJKLMNPRTVWXYZ]{8}\d?\b`, null, "German passport number — same alphabet as the ID card", PASSPORT_CONTEXT, true),
    // The separator after the city code is mandatory. When it was optional, a
    // contiguous letter run split across both groups and the hyphen was
    // consumed as the *second* separator, so any "LETTERS-DIGITS" token
    // matched: ICD-10 parsed as city "IC" + letters "D" + "-" + "10", and
    // ISO-9001, COVID-19, RFC-2822, POL-2025 likewise. A real plate always
    // separates the city code: "B-AB 1234", "M-XY 99".
    p(EntityType.LICENSE_PLATE, String.raw`\b[A-ZÄÖÜ]{1,3}[\s\-][A-Z]{1,2}[\s\-]?\d{1,4}[EH]?\b`, null, "German license plate — city code + letters + digits"),
    p(EntityType.POSTAL_CODE, String.raw`\b\d{5}\b`, null, "German postal code — 5 digits", ["PLZ", "Postleitzahl", "postal code", "postcode", "Anschrift", "Adresse", "Wohnort", "Ort", "Stadt", "wohnt", "wohnhaft", "Straße", "Str.", "Weg", "Platz", "Allee", "Ring"], true),
    p(EntityType.CHAMBER_OF_COMMERCE, String.raw`\bHR[AB]\s?\d{4,6}(?:\s[A-Z]\b)?`, null, "German Handelsregisternummer — HRA/HRB + digits"),
    p(EntityType.SSN, String.raw`\b\d{2}[\s]?\d{6}[\s]?[A-Z][\s]?\d{3}\b`, null, "German Rentenversicherungsnummer — 12 chars", ["Rentenversicherung", "RV-Nummer", "Sozialversicherung", "SV-Nummer", "Versicherungsnummer", "Rentenversicherungsnummer", "Sozialversicherungsnummer", "SVNR", "SV-Nr", "RVNR"], true),
    p(EntityType.TAX_ID, String.raw`\b\d{2,3}/\d{3,4}/\d{4,5}\b`, null, "German Steuernummer — FF/BBB/UUUUP format", ["Steuernummer", "St.-Nr", "StNr", "Finanzamt", "Steuer"], true),
    p(EntityType.TAX_ID, String.raw`\b\d{13}\b`, null, "German Steuernummer — 13-digit ELSTER format", ["Steuernummer", "St.-Nr", "StNr", "Finanzamt", "Steuer"], true),
    p(EntityType.HEALTH_INSURANCE, String.raw`\b[A-Z]\d{9}\b`, null, "German Versichertennummer — letter + 9 digits", ["Versichertennummer", "Krankenversicherung", "KV-Nummer", "Krankenkasse", "GKV", "Versichertenkarte", "Versicherter", "Versicherte", "KVNR", "Krankenversichertennummer"], true),
  ],
};

const AT: CountryConfig = {
  code: "AT",
  name: "Austria",
  patterns: [
    // SSN: Austria has no national ID; the SVNr is its separate social-insurance number (rules-engine#111).
    p(EntityType.SSN, String.raw`\b\d{4}\s?\d{6}\b`, "austrian_svnr", "Austrian SVNR — 10 digits with check digit"),
    p(EntityType.IBAN, String.raw`\bAT\d{2}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{4}\b`, "iban", "Austrian IBAN — AT + 18 digits"),
    p(EntityType.VAT, String.raw`\bATU[\s.]?\d{8}\b`, null, "Austrian VAT (UID) — ATU + 8 digits"),
    p(EntityType.PHONE, String.raw`\b0\d{3,4}[\s\-]?\d{5,8}\b`, null, "Austrian national phone"),
    // Short area codes (Vienna is "01") split across three groups:
    // "01 53460 2215". The pattern above requires 3-4 digits after the trunk
    // 0, so it never matched these. Both separators are mandatory here, which
    // keeps "01 2025" (a date fragment) out.
    p(EntityType.PHONE, String.raw`\b0\d{1,4}[\s\-/]\d{3,7}[\s\-/]\d{2,6}\b(?![.,/:]\d)`, null, "Austrian national phone — short area code, grouped"),
    p(EntityType.PHONE, String.raw`\+43\s?\d{3,4}[\s\-]?\d{5,8}`, null, "Austrian international phone — +43"),
    p(EntityType.LICENSE_PLATE, String.raw`\b[A-ZÄÖÜ]{1,2}\s?\d{1,5}\s?[A-Z]{1,2}\b`, null, "Austrian license plate — district + number + letters", ["Kennzeichen", "Nummernschild", "Kfz-Kennzeichen"], true),
    p(EntityType.POSTAL_CODE, String.raw`\b[1-9]\d{3}\b`, null, "Austrian postal code — 4 digits", ["PLZ", "Postleitzahl", "Adresse", "Anschrift", "Straße", "Str.", "Gasse", "Weg", "Platz", "Postal:", "Wohnort"], true),
    p(EntityType.POSTAL_CODE, String.raw`(?<=, )[1-9]\d{3}(?= [A-Z])`, null, "Austrian postal code — in address structure"),
  ],
};

const CH: CountryConfig = {
  code: "CH",
  name: "Switzerland",
  patterns: [
    p(EntityType.NATIONAL_ID, String.raw`\b756\.\d{4}\.\d{4}\.\d{2}\b`, "swiss_ahv", "Swiss AHV number — 756.XXXX.XXXX.XY with EAN-13 check"),
    // Dotted, check digit not required when the document names it nearby (rules-engine#82).
    p(EntityType.NATIONAL_ID, String.raw`\b756\.\d{4}\.\d{4}\.\d{2}\b`, null, "Swiss AHV number — dotted, check digit not required beside AVS/AHV", ["AVS", "AHV"], true),
    p(EntityType.NATIONAL_ID, String.raw`\b756\d{10}\b`, "swiss_ahv", "Swiss AHV number — compact 13 digits"),
    p(EntityType.CHAMBER_OF_COMMERCE, String.raw`\bCHE[\-\s]?\d{3}\.?\d{3}\.?\d{3}\b`, null, "Swiss UID — CHE-XXX.XXX.XXX"),
    p(EntityType.VAT, String.raw`\bCHE[\-\s]?\d{3}\.?\d{3}\.?\d{3}\s?(?:MWST|TVA|IVA)\b`, null, "Swiss VAT — CHE + digits + MWST/TVA/IVA"),
    p(EntityType.IBAN, String.raw`\bCH\d{2}\s?[A-Z0-9]{4}\s?[A-Z0-9]{4}\s?[A-Z0-9]{4}\s?[A-Z0-9]{4}\s?[A-Z0-9]\b`, "iban", "Swiss IBAN — CH + 19 alphanumeric"),
    p(EntityType.PHONE, String.raw`\b0\d{2}\s?\d{3}\s?\d{2}\s?\d{2}\b`, null, "Swiss national phone — 0XX XXX XX XX"),
    p(EntityType.PHONE, String.raw`\+41\s?\d{2}\s?\d{3}\s?\d{2}\s?\d{2}`, null, "Swiss international phone — +41"),
    p(EntityType.LICENSE_PLATE, String.raw`\b[A-Z]{2}\s?\d{1,6}\b`, null, "Swiss license plate — canton + number", ["Kontrollschild", "Nummernschild", "plaque", "immatriculation", "Kennzeichen"], true),
    p(EntityType.POSTAL_CODE, String.raw`\b[1-9]\d{3}\b`, null, "Swiss postal code — 4 digits", ["PLZ", "Postleitzahl", "code postal", "NPA", "Adresse", "Anschrift", "adresse", "rue", "Straße", "Str.", "Gasse", "chemin", "Postal:", "Wohnort"], true),
    p(EntityType.POSTAL_CODE, String.raw`(?:(?<=, )|(?<=, CH-)|(?<=^CH-)|(?<=\nCH-))[1-9]\d{3}(?= [A-Z])`, null, "Swiss postal code — in address structure"), // also "…, CH-8004 Zürich" and a "CH-8004 Zürich" line (rules-engine#58)
  ],
};

const FR: CountryConfig = {
  code: "FR",
  name: "France",
  patterns: [
    // Healthcare-provider numbers, behind their label: no shape of their own, so without a pattern nothing claimed them, or a phone or a foreign checksum did (canon HEALTHCARE_PROVIDER; rules-engine#111).
    p(EntityType.HEALTHCARE_PROVIDER, String.raw`\b\d{11}\b`, null, "French RPPS — 11 digits", ["RPPS", "Répertoire Partagé des Professionnels"], true),
    p(EntityType.HEALTHCARE_PROVIDER, String.raw`\b\d{9}\b`, null, "French ADELI — 9 digits", ["ADELI"], true),
    p(EntityType.NATIONAL_ID, String.raw`\b[12]\s?\d{2}\s?(?:0[1-9]|1[0-2]|[2-9]\d)\s?\d{2}[0-9AB]?\s?\d{3}\s?\d{3}\s?\d{2}\b`, "french_nir", "French NIR/INSEE — 15 digits with mod-97 check"),
    p(EntityType.NATIONAL_ID, String.raw`\b\d{12}\b`, null, "French CNI (old format) — 12 digits", ["carte d'identité", "CNI", "carte nationale", "identity card", "pièce d'identité"], true),
    p(EntityType.IBAN, String.raw`\bFR\d{2}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{3}\b`, "iban", "French IBAN — FR + 25 digits/letters"),
    // The SIREN in its printed 3-3-3 groups too (rules-engine#193).
    p(EntityType.VAT, String.raw`\bFR\s?[0-9A-HJ-NP-Z]{2}\s?\d{3}\s?\d{3}\s?\d{3}\b`, "vat_fr", "French VAT — FR + 2 chars + 9 digits (SIREN)"),
    p(EntityType.PHONE, String.raw`\b0[1-9][\s.\-]?\d{2}[\s.\-]?\d{2}[\s.\-]?\d{2}[\s.\-]?\d{2}\b`, null, "French national phone — 0x xx xx xx xx"),
    p(EntityType.PHONE, String.raw`\+33\s?[1-9][\s.\-]?\d{2}[\s.\-]?\d{2}[\s.\-]?\d{2}[\s.\-]?\d{2}`, null, "French international phone — +33"),
    p(EntityType.PASSPORT, String.raw`\b\d{2}[A-Z]{2}\d{5}\b`, null, "French passport — 2 digits + 2 letters + 5 digits", PASSPORT_CONTEXT, true),
    p(EntityType.LICENSE_PLATE, String.raw`\b[A-Z]{2}[\-\s]?\d{3}[\-\s]?[A-Z]{2}\b`, null, "French license plate — AA-123-AA"),
    p(EntityType.POSTAL_CODE, String.raw`\b(?:0[1-9]|[1-8]\d|9[0-5]|97[1-6])\d{3}\b`, null, "French postal code — 5 digits (department prefix)", ["code postal", "CP", "postal code", "postcode", "adresse", "domicile", "domicilié", "résidant", "rue", "avenue", "boulevard", "place", "chemin", "allée", "impasse", "ville"], true),
    p(EntityType.CHAMBER_OF_COMMERCE, String.raw`\b\d{3}\s?\d{3}\s?\d{3}\b`, null, "French SIREN — 9 digits", ["SIREN", "siren", "RCS", "entreprise", "immatricul", "numéro d'entreprise", "registre du commerce"], true),
    p(EntityType.CHAMBER_OF_COMMERCE, String.raw`\b\d{3}\s?\d{3}\s?\d{3}\s?\d{5}\b`, null, "French SIRET — 14 digits (SIREN + NIC)", ["SIRET", "siret", "établissement", "immatricul"], true),
    p(EntityType.TAX_ID, String.raw`\b\d{13}\b`, null, "French numéro fiscal (SPI) — 13 digits", ["numéro fiscal", "SPI", "référence fiscale", "avis d'impôt", "impôt sur le revenu", "déclaration fiscale", "fiscal"], true),
  ],
};

const DK: CountryConfig = {
  code: "DK",
  name: "Denmark",
  patterns: [
    p(EntityType.NATIONAL_ID, String.raw`\b(?:0[1-9]|[12]\d|3[01])(?:0[1-9]|1[0-2])\d{2}-\d{4}\b`, null, "Danish CPR-nummer — DDMMYY-XXXX with dash"),
    p(EntityType.NATIONAL_ID, String.raw`\b(?:0[1-9]|[12]\d|3[01])(?:0[1-9]|1[0-2])\d{6}\b`, "danish_cpr", "Danish CPR-nummer — 10 digits compact (date-validated)"),
    // Space-separated, behind a CPR label (rules-engine#188).
    p(EntityType.NATIONAL_ID, String.raw`\b(?:0[1-9]|[12]\d|3[01])(?:0[1-9]|1[0-2])\d{2} \d{4}\b`, "danish_cpr", "Danish CPR-nummer — DDMMYY XXXX with a space (label required)", ["CPR", "cpr-nr", "cpr-nummer", "personnummer", "sygesikring", "vedr"], true),
    p(EntityType.IBAN, String.raw`\bDK\d{2}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{2}\b`, "iban", "Danish IBAN — DK + 16 digits"),
    // Domestic account, reg.nr. + kontonr., one span (rules-engine#188).
    p(EntityType.BANK_ACCOUNT, String.raw`\b\d{4}(?:[ \t]*[,/\-][ \t]*|[ \t]+)(?:(?:[Kk]onto(?:nummer|nr\.?)?|[Kk]onto[ \t]*nr\.?)[ \t]*:?[ \t]*)?\d{6,10}\b`, null, "Danish domestic account — reg.nr. + kontonr. (label required)", ["reg.nr", "reg. nr", "regnr", "registreringsnummer", "kontonr", "konto nr", "kontonummer", "NemKonto"], true),
    p(EntityType.VAT, String.raw`\bDK\s?\d{8}\b`, "danish_vat", "Danish VAT (CVR) — DK + 8 digits with mod-11"),
    p(EntityType.CHAMBER_OF_COMMERCE, String.raw`\b\d{8}\b`, "danish_vat", "Danish CVR number — 8 digits with mod-11", ["CVR", "CVR-nummer", "virksomhedsnummer", "virksomhedsregisteret"], true),
    // Kørekort: 8 digits, the phone shape, behind its label (rules-engine#188).
    p(EntityType.DRIVERS_LICENSE, String.raw`\b\d{8}\b`, null, "Danish driving licence — 8 digits (label required)", ["kørekort", "kørekortnummer", "kørekort nr"], true),
    p(EntityType.PHONE, String.raw`\b[2-9]\d\s?\d{2}\s?\d{2}\s?\d{2}\b`, null, "Danish phone — 8 digits"),
    p(EntityType.PHONE, String.raw`\+45\s?\d{2}\s?\d{2}\s?\d{2}\s?\d{2}`, null, "Danish international phone — +45"),
    // The spaced Danish form needs no label, but never takes the front of a
    // longer number (rules-engine#192). Other spacings keep a label.
    p(EntityType.LICENSE_PLATE, String.raw`(?<![\-/])\b[A-Z]{2} \d{2} \d{3}\b(?![ \t]?\d)(?![ \t]?\/)`, null, "Danish license plate — AA XX XXX, spaced"),
    p(EntityType.LICENSE_PLATE, String.raw`\b[A-Z]{2}\s?\d{2}\s?\d{3}\b`, null, "Danish license plate — AA XX XXX (label required)", ["nummerplade", "registreringsnummer", "reg.nr", "køretøj", "reg. nr", "reg nr", "regnr", "indregistreret", "firmabil", "leasingbil", "parkeret", "parkering", "kørsel"], true),
    // "DK-2100 København Ø": the prefix belongs to the code (rules-engine#188).
    p(EntityType.POSTAL_CODE, String.raw`\bDK-[1-9]\d{3}\b(?=[ \t]+[A-ZÆØÅ])`, null, "Danish postal code — DK-NNNN before a town"),
    p(EntityType.POSTAL_CODE, String.raw`\b[1-9]\d{3}\b`, null, "Danish postal code — 4 digits (1000-9999)", ["postnummer", "postby", "postnr", "adresse", "bopæl", "bopælsadresse", "gade", "vej", "allé", "plads", "torv", "stræde", "boulevard", "Arbejdssted"], true),
  ],
};

const SE: CountryConfig = {
  code: "SE",
  name: "Sweden",
  patterns: [
    p(EntityType.NATIONAL_ID, String.raw`\b\d{8}[-+]?\d{4}\b`, "swedish_pnr", "Swedish personnummer — 12-digit form with Luhn check"),
    p(EntityType.NATIONAL_ID, String.raw`\b\d{6}[-+]\d{4}\b`, "swedish_pnr", "Swedish personnummer — 10-digit with separator"),
    p(EntityType.NATIONAL_ID, String.raw`\b\d{10}\b`, "swedish_pnr", "Swedish personnummer — 10-digit compact (Luhn-validated)"),
    p(EntityType.IBAN, String.raw`\bSE\d{2}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{4}\b`, "iban", "Swedish IBAN — SE + 22 digits"),
    p(EntityType.VAT, String.raw`\bSE\d{12}\b`, null, "Swedish VAT — SE + 12 digits"),
    p(EntityType.PHONE, String.raw`\b0\d{1,3}[\-\s]?\d{2,3}[\s]?\d{2,3}[\s]?\d{2}\b`, null, "Swedish national phone"),
    p(EntityType.PHONE, String.raw`\+46\s?\d{1,3}[\s\-]?\d{2,3}[\s\-]?\d{2,3}[\s\-]?\d{2}`, null, "Swedish international phone — +46"),
    p(EntityType.LICENSE_PLATE, String.raw`\b[A-Z]{3}\s?\d{2}[A-Z0-9]\b`, null, "Swedish license plate — ABC 123 or ABC 12A"),
    p(EntityType.POSTAL_CODE, String.raw`\b\d{3}\s?\d{2}\b`, null, "Swedish postal code — 5 digits (XXX XX)", ["postnummer", "postort", "postkod", "adress", "Postal:", "Address:", "bostadsadress", "gatuadress", "boende", "gatan", "vägen", "gata", "väg", "allé", "plats", "torg", "stigen", "Bostadsadress"], true),
    p(EntityType.POSTAL_CODE, String.raw`\b\d{4}\s\d{2}\b`, null, "Swedish postal code — XXXX XX variant", ["postnummer", "postort", "postkod", "adress", "Postal:", "Address:", "bostadsadress", "gatuadress", "boende", "gatan", "vägen", "gata", "väg", "allé"], true),
    p(EntityType.POSTAL_CODE, String.raw`\b\d{6}\b`, null, "Swedish postal code — 6-digit compact", ["postnummer", "postort", "postkod", "adress", "Postal:", "Address:", "bostadsadress", "gatuadress", "boende", "gatan", "vägen", "gata", "väg", "allé"], true),
    p(EntityType.CHAMBER_OF_COMMERCE, String.raw`\b\d{6}-?\d{4}\b`, null, "Swedish organisationsnummer — 10 digits", ["organisationsnummer", "org.nr", "org nr", "Bolagsverket", "registreringsnummer"], true),
  ],
};

const NO: CountryConfig = {
  code: "NO",
  name: "Norway",
  patterns: [
    p(EntityType.NATIONAL_ID, String.raw`\b\d{11}\b`, "norwegian_fnr", "Norwegian fødselsnummer — 11 digits compact"),
    p(EntityType.NATIONAL_ID, String.raw`\b\d{6}\s\d{5}\b`, "norwegian_fnr", "Norwegian fødselsnummer — with space"),
    p(EntityType.IBAN, String.raw`\bNO\d{2}\s?\d{4}\s?\d{4}\s?\d{3}\b`, "iban", "Norwegian IBAN — NO + 13 digits"),
    p(EntityType.VAT, String.raw`\bNO\s?\d{9}\s?MVA\b`, null, "Norwegian VAT — NO + 9 digits + MVA"),
    p(EntityType.CHAMBER_OF_COMMERCE, String.raw`\b[89]\d{8}\b`, "norwegian_org", "Norwegian organisasjonsnummer — 9 digits (starts 8/9)"),
    p(EntityType.PHONE, String.raw`\b[2-9]\d\s?\d{2}\s?\d{2}\s?\d{2}\b`, null, "Norwegian phone — 8 digits"),
    p(EntityType.PHONE, String.raw`\+47\s?\d{2}\s?\d{2}\s?\d{2}\s?\d{2}`, null, "Norwegian international phone — +47"),
    // Only the letters Norway issues (no I, M, O or Q); behind a plate label any
    // two capitals (rules-engine#258).
    p(EntityType.LICENSE_PLATE, String.raw`\b[A-HJ-LNPR-Z]{2}\s?\d{5}\b`, null, "Norwegian license plate — AA XXXXX"),
    p(EntityType.LICENSE_PLATE, String.raw`\b[A-Z]{2}\s?\d{5}\b`, null, "Norwegian license plate — AA XXXXX, behind its label", ["kjennemerke", "registreringsnummer", "reg.nr", "regnr", "skilt", "nummerplate", "kjennetegn"], true),
    // The rest of that shape is still masked, as a reference: "AM 40217" (a
    // Greek register number), "ID 40217".
    p(EntityType.INTERNAL_ID, String.raw`\b(?:[IMOQ][A-Z]|[A-Z][IMOQ])\s?\d{5}\b`, null, "Two capitals and five digits outside Norway's plate series — a reference"),
    p(EntityType.POSTAL_CODE, String.raw`\b\d{4}\b`, null, "Norwegian postal code — 4 digits", ["postnummer", "poststed", "postnr", "adresse", "bostedsadresse", "gate", "vei", "veien", "gata", "plass", "stien", "allé", "Postal:", "Address:"], true),
  ],
};

const FI: CountryConfig = {
  code: "FI",
  name: "Finland",
  patterns: [
    p(EntityType.NATIONAL_ID, String.raw`\b\d{6}[-+ABCDEFYXWVU]\d{3}[0-9A-FHJK-NPR-Y]\b`, "finnish_hetu", "Finnish HETU — DDMMYYCZZZQ with mod-31 check"),
    p(EntityType.IBAN, String.raw`\bFI\d{2}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{2}\b`, "iban", "Finnish IBAN — FI + 16 digits"),
    p(EntityType.VAT, String.raw`\bFI[\s.]?\d{8}\b`, null, "Finnish VAT — FI + 8 digits"),
    p(EntityType.CHAMBER_OF_COMMERCE, String.raw`\b\d{7}-\d\b`, "finnish_business_id", "Finnish Y-tunnus — 7 digits + check digit"),
    p(EntityType.PHONE, String.raw`\b0\d{1,2}\s?\d{3,4}\s?\d{3,4}\b`, null, "Finnish national phone"),
    p(EntityType.PHONE, String.raw`\+358\s?\d{1,3}[\s\-]?\d{3,4}[\s\-]?\d{3,4}`, null, "Finnish international phone — +358"),
    p(EntityType.LICENSE_PLATE, String.raw`\b[A-Z]{2,3}[\-\s]?\d{3}\b`, null, "Finnish license plate — ABC-123", ["rekisteritunnus", "rekisterinumero", "rekisterikilpi", "ajoneuvo"], true),
    p(EntityType.POSTAL_CODE, String.raw`\b\d{5}\b`, null, "Finnish postal code — 5 digits", ["postinumero", "postitoimipaikka", "osoite", "kotiosoite", "katuosoite"], true),
  ],
};

const IS: CountryConfig = {
  code: "IS",
  name: "Iceland",
  patterns: [
    p(EntityType.NATIONAL_ID, String.raw`\b\d{6}-?\d{4}\b`, "icelandic_kt", "Icelandic kennitala — 10 digits with mod-11 check"),
    p(EntityType.IBAN, String.raw`\bIS\d{2}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{2}\b`, "iban", "Icelandic IBAN — IS + 24 digits"),
    p(EntityType.PHONE, String.raw`\b[3-9]\d{2}\s\d{4}\b`, null, "Icelandic phone — XXX XXXX (space-separated)"),
    p(EntityType.PHONE, String.raw`\b[3-9]\d{6}\b`, null, "Icelandic phone — 7 digits compact", ["sími", "símanúmer", "farsími", "gsm", "phone", "tel", "hringja", "hringdu", "ná í", "nás á", "nás", "SMS", "sent to"], true),
    p(EntityType.PHONE, String.raw`\+354\s?\d{3}\s?\d{4}`, null, "Icelandic international phone — +354"),
    p(EntityType.LICENSE_PLATE, String.raw`\b[A-Z]{2}\s?\d{3}\b`, null, "Icelandic license plate — XX 123", ["skráningarnúmer", "bílnúmer", "ökutæki", "bifreið", "plata"], true),
    p(EntityType.POSTAL_CODE, String.raw`\b[1-9]\d{2}\b`, null, "Icelandic postal code — 3 digits", ["póstnúmer", "póstfang", "staður", "heimilisfang", "Postal:", "Address:"], true),
  ],
};

const IT: CountryConfig = {
  code: "IT",
  name: "Italy",
  patterns: [
    p(EntityType.NATIONAL_ID, String.raw`\b[A-Z]{6}[\dLMNPQRSTUV]{2}[ABCDEHLMPRST][\dLMNPQRSTUV]{2}[A-Z][\dLMNPQRSTUV]{3}[A-Z]\b`, "italian_cf", "Italian Codice Fiscale — 16 chars with check letter"),
    p(EntityType.IBAN, String.raw`\bIT\d{2}\s?[A-Z]\d{3}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{3}\b`, "iban", "Italian IBAN — IT + 25 chars (grouped)"),
    p(EntityType.IBAN, String.raw`\bIT\d{2}[A-Z]\d{22}\b`, "iban", "Italian IBAN — compact"),
    p(EntityType.VAT, String.raw`\bIT[\s.]?\d{11}\b`, null, "Italian Partita IVA — IT + 11 digits"),
    p(EntityType.PHONE, String.raw`\b3\d{2}[\s\-]?\d{3}[\s\-]?\d{4}\b`, null, "Italian mobile phone — 3XX XXXXXXX"),
    p(EntityType.PHONE, String.raw`\b0\d{1,3}[\s\-]?\d{6,8}\b`, null, "Italian landline phone — compact"),
    p(EntityType.PHONE, String.raw`\b0\d{1,2}[\s\-]\d{3}[\s\-]\d{4}\b`, null, "Italian landline phone — 0XX XXX XXXX"),
    p(EntityType.PHONE, String.raw`\+39\s?\d{2,3}[\s\-]?\d{3,4}[\s\-]?\d{3,4}`, null, "Italian international phone — +39"),
    p(EntityType.LICENSE_PLATE, String.raw`\b[A-Z]{2}\s?\d{3}\s?[A-Z]{2}\b`, null, "Italian license plate — AA XXX AA"),
    p(EntityType.POSTAL_CODE, String.raw`\b\d{5}\b`, null, "Italian CAP — 5 digits", ["CAP", "codice postale", "codice di avviamento", "indirizzo", "via", "viale", "piazza", "corso", "largo", "vicolo", "Domicilio", "domicilio", "Residenza", "residenza", "Postal:"], true),
  ],
};

const ES: CountryConfig = {
  code: "ES",
  name: "Spain",
  patterns: [
    p(EntityType.NATIONAL_ID, String.raw`\b\d{8}[A-Z]\b`, "spanish_dni", "Spanish DNI — 8 digits + mod-23 check letter"),
    p(EntityType.NATIONAL_ID, String.raw`\b[XYZ]\d{7}[A-Z]\b`, "spanish_nie", "Spanish NIE — X/Y/Z + 7 digits + check letter"),
    p(EntityType.IBAN, String.raw`\bES\d{2}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{4}\b`, "iban", "Spanish IBAN — ES + 22 digits"),
    p(EntityType.VAT, String.raw`\bES[\s.]?[A-Z0-9]\d{7}[A-Z0-9]\b`, null, "Spanish VAT (NIF/CIF) — ES + letter/digit + 7 digits + letter/digit"),
    p(EntityType.PHONE, String.raw`\b[679]\d{2}[\s\-]?\d{3}[\s\-]?\d{3}\b`, null, "Spanish phone — XXX XXX XXX"),
    p(EntityType.PHONE, String.raw`\b[679]\d{8}\b`, null, "Spanish phone — 9 digits compact"),
    p(EntityType.PHONE, String.raw`\b[679]\d[\s\-]?\d{3}[\s\-]?\d{2}[\s\-]?\d{2}\b`, null, "Spanish phone — XX XXX XX XX"),
    // 3-2-2-2. Just as common as the groupings above and absent until now:
    // "705 97 55 11" matched no phone pattern at all, which cost 674 Spanish
    // numbers — the single largest PHONE gap.
    p(EntityType.PHONE, String.raw`\b[679]\d{2}[\s\-]?\d{2}[\s\-]?\d{2}[\s\-]?\d{2}\b`, null, "Spanish mobile/landline — 3-2-2-2 grouping"),
    p(EntityType.PHONE, String.raw`\+34\s?[679]\d{2}[\s\-]?\d{3}[\s\-]?\d{3}`, null, "Spanish international phone — +34"),
    // A single space, not \s: \s matched a line break, so a year ending one
    // line and a label starting the next ("2002\nCPR") read as one
    // registration — 310 times across the corpus.
    // Any space but a line break between digits and letters (rules-engine#257).
    p(EntityType.LICENSE_PLATE, String.raw`\b\d{4}[^\S\r\n]?[BCDFGHJKLMNPRSTVWXYZ]{3}\b`, null, "Spanish license plate — 4 digits + 3 letters"),
    p(EntityType.POSTAL_CODE, String.raw`\b(?:0[1-9]|[1-4]\d|5[0-2])\d{3}\b`, null, "Spanish postal code — 5 digits (01000-52999)", ["código postal", "C.P.", "CP", "dirección", "domicilio", "calle", "avenida", "plaza", "paseo", "camino", "Postal:"], true),
  ],
};

const PT: CountryConfig = {
  code: "PT",
  name: "Portugal",
  patterns: [
    p(EntityType.NATIONAL_ID, String.raw`\b(?:[1-35-9]\d|45)\d{7}\b`, "portuguese_nif", "Portuguese NIF — 9 digits compact"),
    p(EntityType.NATIONAL_ID, String.raw`\b(?:[1-35-9]\d|45)\d[\s.]\d{3}[\s.]\d{3}\b`, "portuguese_nif", "Portuguese NIF — spaced (XXX XXX XXX)"),
    p(EntityType.IBAN, String.raw`\bPT\d{2}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{5}\b`, "iban", "Portuguese IBAN — PT + 23 digits"),
    p(EntityType.VAT, String.raw`\bPT[\s.]?\d{9}\b`, null, "Portuguese VAT — PT + 9 digits"),
    p(EntityType.PHONE, String.raw`\b[29]\d{2}[\s\-]?\d{3}[\s\-]?\d{3}\b`, null, "Portuguese phone — 9 digits"),
    p(EntityType.PHONE, String.raw`\b[29]\d{8}\b`, null, "Portuguese phone — 9 digits compact"),
    p(EntityType.PHONE, String.raw`\+351\s?[29]\d{2}[\s\-]?\d{3}[\s\-]?\d{3}`, null, "Portuguese international phone — +351"),
    // The four formats Portugal has issued (rules-engine#126).
    p(EntityType.LICENSE_PLATE, String.raw`\b(?:\d{2}-\d{2}-[A-Z]{2}|\d{2}-[A-Z]{2}-\d{2}|[A-Z]{2}-\d{2}-\d{2}|[A-Z]{2}-\d{2}-[A-Z]{2})\b`, null, "Portuguese license plate — AA-XX-XX"),
    // Any three pairs, behind a plate label (rules-engine#126).
    p(EntityType.LICENSE_PLATE, String.raw`\b[A-Z0-9]{2}-[A-Z0-9]{2}-[A-Z0-9]{2}\b`, null, "Portuguese license plate — AA-XX-XX, behind its label",
      ["matrícula", "matricula", "placa", "license plate", "number plate", "plate", "Kennzeichen", "kenteken", "immatriculation", "targa"], true),
    p(EntityType.POSTAL_CODE, String.raw`\b\d{4}-\d{3}\b`, null, "Portuguese postal code — XXXX-XXX"),
  ],
};

const LU: CountryConfig = {
  code: "LU",
  name: "Luxembourg",
  patterns: [
    // Grouped: one horizontal space is optional at each boundary of YYYY MM DD XXX XX (rules-engine#49).
    p(EntityType.NATIONAL_ID, String.raw`\b(?:19|20)\d{2}[^\S\r\n]?(?:0[1-9]|1[0-2])[^\S\r\n]?(?:0[1-9]|[12]\d|3[01])[^\S\r\n]?\d{3}[^\S\r\n]?\d{2}\b`, null, "Luxembourg Matricule — grouped (YYYY MM DD XXX XX, any spaces)"),
    p(EntityType.NATIONAL_ID, String.raw`\b(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{5}\b`, null, "Luxembourg Matricule — 13 digits compact"),
    p(EntityType.IBAN, String.raw`\bLU\d{2}\s?[A-Z0-9]{4}\s?[A-Z0-9]{4}\s?[A-Z0-9]{4}\s?[A-Z0-9]{4}\b`, "iban", "Luxembourg IBAN — LU + 2 check digits + 16 alphanumeric"),
    // And grouped 2-3-3, "LU 27 384 916" (rules-engine#193).
    p(EntityType.VAT, String.raw`\bLU\s?\d{2}\s?\d{3}\s?\d{3}\b`, "vat_lu", "Luxembourg VAT — LU + 8 digits"),
    p(EntityType.PHONE, String.raw`\b(?:2[0-9]|[4-9]\d)[\s\-]?\d{2}[\s\-]?\d{2}[\s\-]?\d{2}\b`, null, "Luxembourg national phone — 8 digits with separators"),
    p(EntityType.PHONE, String.raw`\b(?:2[0-9]|[4-9]\d)\d{6}\b`, null, "Luxembourg national phone — 8 digits compact"),
    p(EntityType.PHONE, String.raw`\b6[2-9]\d[\s\-]?\d{3}[\s\-]?\d{3}\b`, null, "Luxembourg mobile phone — 6xx xxx xxx"),
    p(EntityType.PHONE, String.raw`\+352\s?\d{2,3}[\s\-]?\d{2,3}[\s\-]?\d{2,4}`, null, "Luxembourg international phone — +352"),
    p(EntityType.POSTAL_CODE, String.raw`\bL[\-\s]?\d{4}\b`, null, "Luxembourg postal code — L-XXXX"),
    p(EntityType.LICENSE_PLATE, String.raw`\b[A-Z]{2}[\s\-]?\d{3,5}\b`, null, "Luxembourg license plate — 2 letters + 3-5 digits", ["plaque", "immatriculation", "Kennzeichen", "nummerplaat", "véhicule", "voiture", "Fahrzeug", "immatriculé"], true),
    p(EntityType.CHAMBER_OF_COMMERCE, String.raw`\b[ABCDEFGJ]\s?\d{4,6}\b`, null, "Luxembourg RCS number — letter + digits", ["RCS", "Registre de Commerce", "Handelsregister", "registre", "inscrit"], true),
  ],
};

const PL: CountryConfig = {
  code: "PL",
  name: "Poland",
  patterns: [
    // Healthcare-provider numbers, behind their label: no shape of their own, so without a pattern nothing claimed them, or a phone or a foreign checksum did (canon HEALTHCARE_PROVIDER; rules-engine#111).
    p(EntityType.HEALTHCARE_PROVIDER, String.raw`\b\d{7}\b`, null, "Polish PWZ — 7 digits", ["PWZ", "prawa wykonywania zawodu", "prawo wykonywania zawodu"], true),
    p(EntityType.NATIONAL_ID, String.raw`\b\d{11}\b`, "polish_pesel", "Polish PESEL — 11 digits"),
    // NIP in the company (3-3-2-2) or the personal (3-2-2-3) grouping (rules-engine#94).
    p(EntityType.TAX_ID, String.raw`\b(?:\d{3}-?\d{3}-?\d{2}-?\d{2}|\d{3}-\d{2}-\d{2}-\d{3})\b`, "polish_nip", "Polish NIP — 10 digits"),
    p(EntityType.IBAN, String.raw`\bPL\d{2}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{4}\b`, "iban", "Polish IBAN — PL + 26 digits"),
    p(EntityType.IBAN, String.raw`\bPL\d{26}\b`, "iban", "Polish IBAN — compact"),
    // NRB, the domestic account number: the IBAN without "PL" (rules-engine#93).
    // Any space but a line break between the groups (rules-engine#202).
    p(EntityType.BANK_ACCOUNT, String.raw`\b\d{2}(?:[^\S\r\n]?\d{4}){6}\b`, "polish_nrb", "Polish NRB — 26 digits, IBAN without PL"),
    p(EntityType.VAT, String.raw`\bPL[\s.]?\d{10}\b`, null, "Polish VAT — PL + 10 digits"),
    p(EntityType.PHONE, String.raw`\b[5-8]\d{2}[\s\-]?\d{3}[\s\-]?\d{3}\b`, null, "Polish phone — 9 digits"),
    p(EntityType.PHONE, String.raw`\b[5-8]\d{8}\b`, null, "Polish phone — compact"),
    p(EntityType.PHONE, String.raw`\+48\s?[5-8]\d{2}[\s\-]?\d{3}[\s\-]?\d{3}`, null, "Polish international phone — +48"),
    // Identity card, REGON, driving licence: each behind its own label (rules-engine#75, #76, #77).
    p(EntityType.NATIONAL_ID, String.raw`\b[A-Z]{3}\s?\d{6}\b`, "polish_id_card", "Polish identity card — 3 letters + 6 digits", ["dowód osobisty", "dowodu osobistego", "dowodem osobistym", "dowód", "dowodu", "nr dowodu", "identity card", "ID card"], true),
    p(EntityType.CHAMBER_OF_COMMERCE, String.raw`\b\d{9}(?:\d{5})?\b`, "polish_regon", "Polish REGON — 9 or 14 digits", ["REGON"], true),
    // KRS: ten digits with the leading zeros, so it begins "00", which no dialled number does (rules-engine#90).
    p(EntityType.CHAMBER_OF_COMMERCE, String.raw`\b00\d{8}\b`, null, "Polish KRS — 10 digits with leading zeros", ["KRS"], true),
    p(EntityType.DRIVERS_LICENSE, String.raw`\b\d{3,6}/\d{2}/\d{3,7}\b`, null, "Polish driving licence number — field 5", ["prawo jazdy", "prawa jazdy", "prawem jazdy", "driving licence", "driving license"], true),
    p(EntityType.DRIVERS_LICENSE, String.raw`\b[A-Z]{2}\s?\d{6,7}\b`, null, "Polish driving licence document number", ["prawo jazdy", "prawa jazdy", "prawem jazdy", "driving licence", "driving license"], true),
    // Military booklet: a 2- or 3-letter series + 7 digits, one identifier, also "seria MS nr 6620419" (rules-engine#102).
    p(EntityType.INTERNAL_ID, String.raw`\b[A-Z]{2,3}(?:\s?|\s+nr\.?\s+)\d{7}\b`, null, "Polish military booklet — series + 7 digits", ["książeczka wojskowa", "książeczki wojskowej", "książeczkę wojskową", "książeczką wojskową", "książeczce wojskowej", "military booklet", "military record book"], true),
    // Residence card and national-visa sticker: 2 letters + 7 digits (rules-engine#103).
    p(EntityType.RESIDENCE_PERMIT, String.raw`\b[A-Z]{2}\s?\d{7}\b`, null, "Polish residence card or visa sticker — 2 letters + 7 digits", ["karta pobytu", "karty pobytu", "kartę pobytu", "kartą pobytu", "CUKR", "naklejka wizowa", "naklejki wizowej", "naklejkę wizową", "naklejką wizową", "residence card", "visa sticker"], true),
    // Case reference (znak sprawy): prefix.class.number.year, one INTERNAL_ID (rules-engine#105).
    p(EntityType.INTERNAL_ID, String.raw`\b[A-ZĄĆĘŁŃÓŚŹŻ]{2,}(?:-[A-Z0-9]{1,6}){0,4}(?:\.[A-Z0-9]{1,6}){0,4}\.\d{3,4}(?:\.\d{1,6}){1,4}\.(?:19|20)\d{2}\b`, null, "Polish case reference (znak sprawy) — prefix.class.number.year", ["znak sprawy", "znak pisma", "znak:", "sygnatura", "sygn.", "sprawa nr", "sprawy nr", "nr sprawy", "decyzj", "postanowieni", "pismo nr"], true),
    p(EntityType.POSTAL_CODE, String.raw`\b\d{2}-\d{3}\b`, null, "Polish postal code — XX-XXX", ["kod pocztowy", "adres", "ulica", "Postal:", "Address:"]),
  ],
};

/** What names a UK vehicle registration mark (rules-engine#214). */
const UK_PLATE_LABELS = ["registration", "reg.", "reg:", "reg no", "number plate", "licence plate", "license plate", "VRM", "VRN"];

const IE: CountryConfig = {
  code: "IE",
  name: "Ireland",
  patterns: [
    // The PPSN is SSN, never NATIONAL_ID: Ireland has no national ID (canon SSN; rules-engine#111).
    p(EntityType.SSN, String.raw`\b\d{7}[A-W][ABWTXZ]?\b`, "irish_pps", "Irish PPS Number — 7 digits + check letter(s)"),
    p(EntityType.IBAN, String.raw`\bIE\d{2}\s?[A-Z]{4}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{2}\b`, "iban", "Irish IBAN — grouped"),
    p(EntityType.IBAN, String.raw`\bIE\d{2}[A-Z]{4}\d{14}\b`, "iban", "Irish IBAN — compact"),
    p(EntityType.VAT, String.raw`\bIE[\s.]?\d{7}[A-Z]\b`, null, "Irish VAT — IE + 7 digits + letter"),
    // Licence plate: year, county code, sequence: 211-D-34872 (rules-engine#214).
    p(EntityType.LICENSE_PLATE, String.raw`(?<![\-:])\b[0-9]{2}[12]?-(?:CE|CN|CW|DL|KE|KK|KY|LD|LH|LK|LM|LS|MH|MN|MO|OY|RN|SO|TN|TS|WD|WH|WX|WW|C|D|G|L|T|W)-[0-9]{1,6}\b(?![\-:])`, null, "Irish licence plate — 211-D-34872"),
    p(EntityType.PHONE, String.raw`\b0[89]\d[\s\-]?\d{3}[\s\-]?\d{4}\b`, null, "Irish mobile — 08X XXX XXXX"),
    p(EntityType.PHONE, String.raw`\b0[89]\d{8}\b`, null, "Irish mobile — compact"),
    p(EntityType.PHONE, String.raw`\b0[1-9]\d{0,2}[\s\-]?\d{5,8}\b`, null, "Irish landline — 0XX XXXXXXX"),
    p(EntityType.PHONE, String.raw`\+353\s?\d{1,3}[\s\-]?\d{3,4}[\s\-]?\d{3,4}`, null, "Irish international phone — +353"),
    p(EntityType.POSTAL_CODE, String.raw`\b[A-Z]\d{2}\s?[A-Z0-9]{4}\b`, null, "Irish Eircode — A65 F4E2", ["Eircode", "postcode", "postal code", "address", "Address:", "Postal:"], true),
  ],
};

const UK: CountryConfig = {
  code: "UK",
  name: "United Kingdom",
  patterns: [
    // A sort code behind its label; no longer found through the Portuguese plate shape (rules-engine#126).
    p(EntityType.BANK_ACCOUNT, String.raw`\b\d{2}-\d{2}-\d{2}\b`, null, "UK sort code — NN-NN-NN, behind its label", ["sort code", "sortcode", "sort-code"], true),
    // Healthcare-provider numbers, behind their label: no shape of their own, so without a pattern nothing claimed them, or a phone or a foreign checksum did (canon HEALTHCARE_PROVIDER; rules-engine#111).
    p(EntityType.HEALTHCARE_PROVIDER, String.raw`\b\d{7}\b`, null, "UK GMC number — 7 digits", ["GMC number", "GMC no", "GMC reference", "GMC reg", "GMC:", "GMC-Nr", "General Medical Council"], true),
    // UK NINO: a social-security number, so SSN, as the canon defaults it (rules-engine#47).
    p(EntityType.SSN, String.raw`\b[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z]\s?\d{2}\s?\d{2}\s?\d{2}\s?[ABCD]\b`, null, "UK National Insurance Number — NINO"),
    // Unique Taxpayer Reference behind its label, with and without a passing
    // check digit, as the AHV number (rules-engine#137, #82).
    p(EntityType.TAX_ID, String.raw`\b\d{5} ?\d{5}\b`, "uk_utr", "UK UTR — 10 digits with check digit, behind its label", UTR_LABELS, true),
    p(EntityType.TAX_ID, String.raw`\b\d{5} ?\d{5}\b`, null, "UK UTR — 10 digits, check digit not required beside its label", UTR_LABELS, true),
    p(EntityType.HEALTH_INSURANCE, String.raw`\b\d{3}\s?\d{3}\s?\d{4}\b`, "uk_nhs", "UK NHS Number — 10 digits with mod-11 check", ["NHS", "NHS number", "health number", "NHS no"], true),
    p(EntityType.IBAN, String.raw`\bGB\d{2}\s?[A-Z]{4}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{2}\b`, "iban", "UK IBAN — grouped"),
    p(EntityType.IBAN, String.raw`\bGB\d{2}[A-Z]{4}\d{14}\b`, "iban", "UK IBAN — compact"),
    p(EntityType.VAT, String.raw`\bGB[\s.]?\d{3}[\s.]?\d{4}[\s.]?\d{2}\b`, null, "UK VAT — GB + 9 digits"),
    p(EntityType.PHONE, String.raw`\b07[4-9]\d{2}[\s\-]?\d{3}[\s\-]?\d{3}\b`, null, "UK mobile — 07XXX XXX XXX"),
    p(EntityType.PHONE, String.raw`\b07[4-9]\d{8}\b`, null, "UK mobile — compact"),
    p(EntityType.PHONE, String.raw`\b0[12]\d{2}[\s\-]?\d{3}[\s\-]?\d{4}\b`, null, "UK landline — 01XX/02XX XXX XXXX"),
    p(EntityType.PHONE, String.raw`\b0[12]\d{2}[\s\-]?\d{4}[\s\-]?\d{4}\b`, null, "UK landline — 01XX XXXX XXXX"),
    p(EntityType.PHONE, String.raw`\b0[12]\d{9,10}\b`, null, "UK landline — compact"),
    p(EntityType.PHONE, String.raw`\+44\s?\d{2,4}[\s\-]?\d{3,4}[\s\-]?\d{3,4}`, null, "UK international phone — +44"),
    // Licence plate AA99 AAA; the compact form behind its label (rules-engine#214).
    p(EntityType.LICENSE_PLATE, String.raw`\b[A-HJ-PR-Y]{2}[0-9]{2} [A-HJ-PR-Z]{3}\b`, null, "UK licence plate — AA99 AAA"),
    p(EntityType.LICENSE_PLATE, String.raw`\b[A-HJ-PR-Y]{2}[0-9]{2}[A-HJ-PR-Z]{3}\b`, null, "UK licence plate — AA99AAA, behind its label", UK_PLATE_LABELS, true),
    p(EntityType.POSTAL_CODE, String.raw`\b[A-Z]{1,2}\d[A-Z\d]?\s?\d[A-Z]{2}\b`, null, "UK postcode"),
  ],
};

const BG: CountryConfig = {
  code: "BG",
  name: "Bulgaria",
  patterns: [
    p(EntityType.NATIONAL_ID, String.raw`\b\d{10}\b`, "bulgarian_egn", "Bulgarian EGN — 10 digits"),
    p(EntityType.IBAN, String.raw`\bBG\d{2}\s?[A-Z]{4}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{2}\b`, "iban", "Bulgarian IBAN — spaced/compact"),
    p(EntityType.VAT, String.raw`\bBG[\s.]?\d{9,10}\b`, null, "Bulgarian VAT — BG + 9/10 digits"),
    p(EntityType.PHONE, String.raw`\b0?[89][789][\s\-]?\d{3}[\s\-]?\d{3,4}\b`, null, "Bulgarian phone — 08X/09X XXX XXX(X)"),
    p(EntityType.PHONE, String.raw`\b0?[89][789]\d{7,8}\b`, null, "Bulgarian phone — compact"),
    p(EntityType.PHONE, String.raw`\+359\s?[89][789][\s\-]?\d{3}[\s\-]?\d{3,4}`, null, "Bulgarian international phone — +359"),
    p(EntityType.POSTAL_CODE, String.raw`\b[1-9]\d{3}\b`, null, "Bulgarian postal code — 4 digits", ["пощенски код", "пощенски", "адрес", "ул.", "Postal:", "Address:"], true),
    p(EntityType.POSTAL_CODE, String.raw`(?<=, )[1-9]\d{3}(?= [A-Z])`, null, "Bulgarian postal code — in address structure"),
  ],
};

const CY: CountryConfig = {
  code: "CY",
  name: "Cyprus",
  patterns: [
    p(EntityType.NATIONAL_ID, String.raw`\b\d{8}[A-Z]\b`, null, "Cypriot TIC / ID — 8 digits + letter"),
    // The same number behind a tax label is the TIC; this candidate wins on the
    // tax cue (rules-engine#238).
    p(EntityType.TAX_ID, String.raw`\b\d{8}[A-Z]\b`, null, "Cypriot TIC — 8 digits + letter, behind a tax label",
      ["φορολογικ", "Φορολογικ", "ΦΟΡΟΛΟΓΙΚ", "TIC", "Tax Identification", "tax identification"], true),
    p(EntityType.IBAN, String.raw`\bCY\d{2}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{4}\b`, "iban", "Cypriot IBAN — grouped"),
    p(EntityType.IBAN, String.raw`\bCY\d{26}\b`, "iban", "Cypriot IBAN — compact"),
    p(EntityType.VAT, String.raw`\bCY[\s.]?\d{8}[A-Z]\b`, null, "Cypriot VAT — CY + 8 digits + letter"),
    p(EntityType.PHONE, String.raw`\b[29]\d{3}[\s\-]?\d{4}\b`, null, "Cypriot phone — XXXX XXXX"),
    p(EntityType.PHONE, String.raw`\b[29]\d[\s\-]?\d{3}[\s\-]?\d{3}\b`, null, "Cypriot phone — XX XXX XXX"),
    p(EntityType.PHONE, String.raw`\b[29]\d{7}\b`, null, "Cypriot phone — compact"),
    p(EntityType.PHONE, String.raw`\+357\s?[29]\d[\s\-]?\d{3}[\s\-]?\d{3,4}`, null, "Cypriot international phone — +357"),
    p(EntityType.POSTAL_CODE, String.raw`\b[1-9]\d{3}\b`, null, "Cypriot postal code — 4 digits", ["Τ.Κ.", "ταχυδρομικός", "address", "Address:", "Postal:", "διεύθυνση"], true),
    p(EntityType.POSTAL_CODE, String.raw`(?<=, )[1-9]\d{3}(?= [A-Z])`, null, "Cypriot postal code — address structure"),
    // Seven digits, behind their labels only (rules-engine#236).
    p(EntityType.NATIONAL_ID, String.raw`\b\d{7}\b`, null, "Cypriot identity card — 7 digits, behind its label", ["ταυτότητας", "ταυτοτητας", "identity card"], true),
    p(EntityType.SSN, String.raw`\b\d{7,8}\b`, null, "Cypriot social insurance number — 7 or 8 digits, behind its label", ["κοινωνικών ασφαλίσεων", "κοινωνικων ασφαλισεων", "κοινωνικής ασφάλισης", "κοινωνικης ασφαλισης", "social insurance"], true),
  ],
};

const CZ: CountryConfig = {
  code: "CZ",
  name: "Czech Republic",
  patterns: [
    p(EntityType.NATIONAL_ID, String.raw`\b\d{6}/?\d{3,4}\b`, "czech_birth_number", "Czech rodné číslo — YYMMDD/SSSC"),
    p(EntityType.IBAN, String.raw`\bCZ\d{2}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{4}\b`, "iban", "Czech IBAN — grouped"),
    p(EntityType.IBAN, String.raw`\bCZ\d{22}\b`, "iban", "Czech IBAN — compact"),
    p(EntityType.VAT, String.raw`\bCZ[\s.]?\d{8,10}\b`, null, "Czech DIČ — CZ + 8-10 digits"),
    p(EntityType.PHONE, String.raw`\b[67]\d{2}[\s\-]?\d{3}[\s\-]?\d{3}\b`, null, "Czech phone — 9 digits"),
    p(EntityType.PHONE, String.raw`\b[67]\d{8}\b`, null, "Czech phone — compact"),
    p(EntityType.PHONE, String.raw`\+420\s?[67]\d{2}[\s\-]?\d{3}[\s\-]?\d{3}`, null, "Czech international phone — +420"),
    p(EntityType.POSTAL_CODE, String.raw`\b\d{3}\s?\d{2}\b`, null, "Czech postal code — XXX XX", ["PSČ", "poštovní", "adresa", "ulice", "Postal:", "Address:"], true),
  ],
};

const SK: CountryConfig = {
  code: "SK",
  name: "Slovakia",
  patterns: [
    p(EntityType.NATIONAL_ID, String.raw`\b\d{6}/?\d{3,4}\b`, "czech_birth_number", "Slovak rodné číslo — same as Czech"),
    p(EntityType.IBAN, String.raw`\bSK\d{2}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{4}\b`, "iban", "Slovak IBAN — grouped"),
    p(EntityType.IBAN, String.raw`\bSK\d{22}\b`, "iban", "Slovak IBAN — compact"),
    p(EntityType.VAT, String.raw`\bSK[\s.]?\d{10}\b`, null, "Slovak VAT — SK + 10 digits"),
    p(EntityType.PHONE, String.raw`\b0?9\d{2}[\s\-]?\d{3}[\s\-]?\d{3}\b`, null, "Slovak phone — 09XX XXX XXX"),
    p(EntityType.PHONE, String.raw`\+421\s?9\d{2}[\s\-]?\d{3}[\s\-]?\d{3}`, null, "Slovak international phone — +421"),
    p(EntityType.POSTAL_CODE, String.raw`\b\d{3}\s?\d{2}\b`, null, "Slovak postal code — XXX XX", ["PSČ", "poštové", "adresa", "ulica", "Postal:", "Address:"], true),
  ],
};

const EE: CountryConfig = {
  code: "EE",
  name: "Estonia",
  patterns: [
    p(EntityType.NATIONAL_ID, String.raw`\b[1-6]\d{10}\b`, "estonian_id", "Estonian isikukood — 11 digits with mod-11 check"),
    p(EntityType.IBAN, String.raw`\bEE\d{2}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{4}\b`, "iban", "Estonian IBAN — grouped"),
    p(EntityType.IBAN, String.raw`\bEE\d{18}\b`, "iban", "Estonian IBAN — compact"),
    p(EntityType.VAT, String.raw`\bEE[\s.]?\d{9}\b`, null, "Estonian VAT (KMKR) — EE + 9 digits"),
    p(EntityType.PHONE, String.raw`\b5\d{3}[\s\-]?\d{4}\b`, null, "Estonian phone — 5XXX XXXX"),
    p(EntityType.PHONE, String.raw`\b5\d{7}\b`, null, "Estonian phone — compact"),
    p(EntityType.PHONE, String.raw`\+372\s?5\d{3}[\s\-]?\d{3,4}`, null, "Estonian international phone — +372"),
    p(EntityType.POSTAL_CODE, String.raw`\b\d{5}\b`, null, "Estonian postal code — 5 digits", ["postiindeks", "sihtnumber", "aadress", "address", "Address:", "Postal:"], true),
  ],
};

const LT: CountryConfig = {
  code: "LT",
  name: "Lithuania",
  patterns: [
    p(EntityType.NATIONAL_ID, String.raw`\b[1-6]\d{10}\b`, "estonian_id", "Lithuanian asmens kodas — 11 digits with mod-11 check"),
    p(EntityType.IBAN, String.raw`\bLT\d{2}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{4}\b`, "iban", "Lithuanian IBAN — grouped"),
    p(EntityType.IBAN, String.raw`\bLT\d{18}\b`, "iban", "Lithuanian IBAN — compact"),
    p(EntityType.VAT, String.raw`\bLT[\s.]?\d{9,12}\b`, null, "Lithuanian VAT (PVM) — LT + 9 or 12 digits"),
    p(EntityType.PHONE, String.raw`\b6\d{2}[\s\-]?\d{2}[\s\-]?\d{3}\b`, null, "Lithuanian phone — 6XX XX XXX"),
    p(EntityType.PHONE, String.raw`\b6\d{7}\b`, null, "Lithuanian phone — compact"),
    p(EntityType.PHONE, String.raw`\b8[\s\-]?6\d{2}[\s\-]?\d{2}[\s\-]?\d{3}\b`, null, "Lithuanian phone — 8 6XX XX XXX (legacy)"),
    p(EntityType.PHONE, String.raw`\+370\s?6\d{2}[\s\-]?\d{2}[\s\-]?\d{3}`, null, "Lithuanian international phone — +370"),
    p(EntityType.POSTAL_CODE, String.raw`\bLT-\d{5}\b`, null, "Lithuanian postal code — LT-XXXXX"),
  ],
};

const LV: CountryConfig = {
  code: "LV",
  name: "Latvia",
  patterns: [
    p(EntityType.NATIONAL_ID, String.raw`\b\d{6}-\d{5}\b`, null, "Latvian personas kods — DDMMYY-XXXXX with dash"),
    p(EntityType.NATIONAL_ID, String.raw`\b(?:0[1-9]|[12]\d|3[01])(?:0[1-9]|1[0-2])\d{7}\b`, null, "Latvian personas kods — 11 digits compact", ["personas kods", "PK", "identifikācijas"], true),
    p(EntityType.IBAN, String.raw`\bLV\d{2}\s?[A-Z]{4}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d\b`, "iban", "Latvian IBAN — grouped"),
    p(EntityType.IBAN, String.raw`\bLV\d{2}[A-Z]{4}\d{13}\b`, "iban", "Latvian IBAN — compact"),
    p(EntityType.VAT, String.raw`\bLV[\s.]?\d{11}\b`, null, "Latvian VAT (PVN) — LV + 11 digits"),
    p(EntityType.PHONE, String.raw`\b[2]\d{3}[\s\-]?\d{4}\b`, null, "Latvian phone — XXXX XXXX"),
    p(EntityType.PHONE, String.raw`\b[2]\d{7}\b`, null, "Latvian phone — compact"),
    p(EntityType.PHONE, String.raw`\+371\s?[2]\d{3}[\s\-]?\d{3,4}`, null, "Latvian international phone — +371"),
    p(EntityType.POSTAL_CODE, String.raw`\bLV-\d{4}\b`, null, "Latvian postal code — LV-XXXX"),
  ],
};

const HR: CountryConfig = {
  code: "HR",
  name: "Croatia",
  patterns: [
    p(EntityType.NATIONAL_ID, String.raw`\b\d{11}\b`, "croatian_oib", "Croatian OIB — 11 digits ISO 7064"),
    p(EntityType.IBAN, String.raw`\bHR\d{2}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{3}\b`, "iban", "Croatian IBAN — 4+4+4+4+3 grouped"),
    p(EntityType.IBAN, String.raw`\bHR\d{2}\s\d{4}\s\d{4}\s\d{4}\s\d{5}\b`, "iban", "Croatian IBAN — 4+4+4+5 grouped"),
    p(EntityType.IBAN, String.raw`\bHR\d{19}\b`, "iban", "Croatian IBAN — compact"),
    p(EntityType.VAT, String.raw`\bHR[\s.]?\d{11}\b`, null, "Croatian PDV — HR + 11 digits"),
    p(EntityType.PHONE, String.raw`\b0?9[12579][\s\-]?\d{3}[\s\-]?\d{3,4}\b`, null, "Croatian phone — 09X XXX XXX(X)"),
    p(EntityType.PHONE, String.raw`\b0?9[12579]\d{7,8}\b`, null, "Croatian phone — compact"),
    p(EntityType.PHONE, String.raw`\+385\s?9[12579][\s\-]?\d{3}[\s\-]?\d{3,4}`, null, "Croatian international phone — +385"),
    p(EntityType.POSTAL_CODE, String.raw`\b[1-5]\d{4}\b`, null, "Croatian postal code — 5 digits", ["poštanski broj", "poštanski", "adresa", "ulica", "Postal:", "Address:"], true),
  ],
};

const HU: CountryConfig = {
  code: "HU",
  name: "Hungary",
  patterns: [
    p(EntityType.NATIONAL_ID, String.raw`\b\d{9}\b`, "hungarian_taj", "Hungarian TAJ — 9 digits compact"),
    p(EntityType.NATIONAL_ID, String.raw`\b\d{3}\s\d{3}\s\d{3}\b`, "hungarian_taj", "Hungarian TAJ — 9 digits spaced"),
    p(EntityType.TAX_ID, String.raw`\b8\d{9}\b`, null, "Hungarian tax ID — 10 digits starting with 8", ["adóazonosító", "adószám", "adóazonosító jel"], true),
    p(EntityType.VAT, String.raw`\bHU[\s.]?\d{8,11}\b`, null, "Hungarian VAT — HU + 8-11 digits", ["adószám", "ÁFA"]),
    p(EntityType.IBAN, String.raw`\bHU\d{2}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{4}\b`, "iban", "Hungarian IBAN — grouped"),
    p(EntityType.IBAN, String.raw`\bHU\d{26}\b`, "iban", "Hungarian IBAN — compact"),
    p(EntityType.PHONE, String.raw`\b06\s?\d{1,2}[\s\-]?\d{3}[\s\-]?\d{3,4}\b`, null, "Hungarian phone — 06 XX XXX XXXX"),
    p(EntityType.PHONE, String.raw`\+36\s?\d{1,2}[\s\-]?\d{3}[\s\-]?\d{3,4}`, null, "Hungarian international phone — +36"),
    p(EntityType.POSTAL_CODE, String.raw`\b[1-9]\d{3}\b`, null, "Hungarian postal code — 4 digits", ["irányítószám", "postai", "cím", "utca", "Postal:", "Address:"], true),
    p(EntityType.POSTAL_CODE, String.raw`(?<=, )[1-9]\d{3}(?= [A-Z])`, null, "Hungarian postal code — in address structure"),
  ],
};

const RO: CountryConfig = {
  code: "RO",
  name: "Romania",
  patterns: [
    p(EntityType.NATIONAL_ID, String.raw`\b[1-8]\d{12}\b`, "romanian_cnp", "Romanian CNP — 13 digits"),
    p(EntityType.IBAN, String.raw`\bRO\d{2}[A-Z]{4}\d{16}\b`, "iban", "Romanian IBAN — RO + 4 letters + 16 digits"),
    p(EntityType.VAT, String.raw`\bRO[\s.]?\d{2,10}\b`, null, "Romanian CUI — RO + 2-10 digits"),
    p(EntityType.PHONE, String.raw`\b0?7[2-9]\d{1}[\s\-]?\d{3}[\s\-]?\d{3,4}\b`, null, "Romanian phone — 07XX XXX XXX(X)"),
    p(EntityType.PHONE, String.raw`\b0?7[2-9]\d{7,8}\b`, null, "Romanian phone — compact"),
    p(EntityType.PHONE, String.raw`\+40\s?7[2-9]\d{1}[\s\-]?\d{3}[\s\-]?\d{3,4}`, null, "Romanian international phone — +40"),
    p(EntityType.POSTAL_CODE, String.raw`\b\d{6}\b`, null, "Romanian postal code — 6 digits", ["cod poștal", "cod postal", "adresă", "strada", "Postal:", "Address:"], true),
  ],
};

const EL: CountryConfig = {
  code: "EL",
  name: "Greece",
  patterns: [
    p(EntityType.TAX_ID, String.raw`\b\d{9}\b`, "greek_afm", "Greek AFM — 9 digits with mod-11 check"),
    p(EntityType.NATIONAL_ID, String.raw`\b\d{11}\b`, "greek_amka", "Greek AMKA — 11 digits with Luhn check"),
    p(EntityType.IBAN, String.raw`\bGR\d{2}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{3}\b`, "iban", "Greek IBAN — grouped"),
    p(EntityType.IBAN, String.raw`\bGR\d{25}\b`, "iban", "Greek IBAN — compact"),
    p(EntityType.VAT, String.raw`\bEL[\s.]?\d{9}\b`, null, "Greek VAT — EL + 9 digits"),
    p(EntityType.PHONE, String.raw`\b69\d[\s\-]?\d{3,4}[\s\-]?\d{4}\b`, null, "Greek mobile phone — 69X XXXX XXXX"),
    p(EntityType.PHONE, String.raw`\b69\d{8}\b`, null, "Greek mobile phone — compact"),
    // Ten digits split once elsewhere: "6944 127305" (rules-engine#238).
    p(EntityType.PHONE, String.raw`\b69(?:\d{2}[\s\-]\d{6}|\d[\s\-]\d{7}|\d{3}[\s\-]\d{5})\b`, null, "Greek mobile phone — 69XX XXXXXX"),
    // 21-28: no Greek area code starts 20 or 29 (rules-engine#188).
    p(EntityType.PHONE, String.raw`\b2[1-8]\d{0,2}[\s\-]?\d{3,4}[\s\-]?\d{3,4}\b`, null, "Greek landline — 2XX XXX XXXX"),
    // A five-digit area code, "26510 74219": the pattern above allows at most
    // four digits before its first gap (rules-engine#239).
    p(EntityType.PHONE, String.raw`\b2[1-8]\d{3}[\s\-]\d{5}\b`, null, "Greek landline — 5-digit area code, 2XXXX XXXXX"),
    p(EntityType.PHONE, String.raw`\+30\s?\d{2,4}[\s\-]?\d{3,4}[\s\-]?\d{3,4}`, null, "Greek international phone — +30"),
    // "ΤΚ 11472": the label without its dots (rules-engine#236).
    p(EntityType.POSTAL_CODE, String.raw`\b\d{3}\s?\d{2}\b`, null, "Greek postal code — XXX XX", ["Τ.Κ.", "Τ.Κ ", "ΤΚ ", "ΤΚ:", "ταχυδρομικός", "address", "Address:", "Postal:", "διεύθυνση", "οδός"], true),
    // No checksum, and a shape too common to match bare: each only behind its
    // Greek label (rules-engine#236). A lookbehind, not \b, before a Greek
    // letter: \b is ASCII-only here.
    p(EntityType.NATIONAL_ID, String.raw`(?<![\p{L}\p{N}_])[Α-ΩA-Z]{2}[\s\-]?\d{6}\b`, null, "Greek identity card (ΑΔΤ) — 2 letters + 6 digits, behind its label", ["ΑΔΤ", "Α.Δ.Τ", "ταυτότητας", "ταυτοτητας"], true),
    p(EntityType.LICENSE_PLATE, String.raw`(?<![\p{L}\p{N}_])[ΑΒΕΗΙΚΜΝΟΡΤΥΧΖABEHIKMNOPTXYZ]{3}[\s\-]?\d{4}\b`, null, "Greek license plate — 3 letters + 4 digits, behind its label", ["κυκλοφορίας", "κυκλοφοριας", "πινακίδα", "πινακιδα", "οχήματος", "οχηματος"], true),
    p(EntityType.PASSPORT, String.raw`(?<![\p{L}\p{N}_])[Α-ΩA-Z]{2}\d{7}\b`, null, "Greek passport — 2 letters + 7 digits, behind its label", ["διαβατήρ", "διαβατηρ"], true),
    p(EntityType.DRIVERS_LICENSE, String.raw`\b\d{9}\b`, null, "Greek driving licence — 9 digits, behind its label", ["άδεια οδήγησης", "αδεια οδηγησης", "άδειας οδήγησης", "αδειας οδηγησης", "δίπλωμα οδήγησης", "διπλωμα οδηγησης"], true),
    // The ΑΜ forms only: "Αρ. μητρώου εργοδότη e-ΕΦΚΑ" is the employer's register.
    p(EntityType.SSN, String.raw`\b\d{7}\b`, null, "Greek social insurance number (ΑΜ ΕΦΚΑ / ΙΚΑ) — 7 digits, behind its label", ["αμ εφκα", "α.μ. εφκα", "α.μ.εφκα", "αμ ε.φ.κ.α", "αμ e-εφκα", "αμ ικα", "α.μ. ικα", "α.μ.ικα", "μητρώου ικα", "μητρώου εφκα", "am ika", "a.m. ika", "am efka"], true),
  ],
};

const SI: CountryConfig = {
  code: "SI",
  name: "Slovenia",
  patterns: [
    p(EntityType.NATIONAL_ID, String.raw`\b\d{13}\b`, "slovenian_emso", "Slovenian EMŠO — 13 digits"),
    p(EntityType.IBAN, String.raw`\bSI\d{2}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{3}\b`, "iban", "Slovenian IBAN — grouped"),
    p(EntityType.IBAN, String.raw`\bSI\d{17}\b`, "iban", "Slovenian IBAN — compact"),
    p(EntityType.VAT, String.raw`\bSI[\s.]?\d{8}\b`, null, "Slovenian DDV — SI + 8 digits"),
    p(EntityType.PHONE, String.raw`\b0?[34567]\d{1}[\s\-]?\d{3}[\s\-]?\d{3}\b`, null, "Slovenian phone — 0XX XXX XXX"),
    p(EntityType.PHONE, String.raw`\b0?[34567]\d{7}\b`, null, "Slovenian phone — compact"),
    p(EntityType.PHONE, String.raw`\+386\s?[34567]\d{1}[\s\-]?\d{3}[\s\-]?\d{3}`, null, "Slovenian international phone — +386"),
    p(EntityType.POSTAL_CODE, String.raw`\b[1-9]\d{3}\b`, null, "Slovenian postal code — 4 digits", ["poštna številka", "poštna", "naslov", "ulica", "Postal:", "Address:"], true),
    p(EntityType.POSTAL_CODE, String.raw`(?<=, )[1-9]\d{3}(?= [A-Z])`, null, "Slovenian postal code — in address structure"),
  ],
};

const MT: CountryConfig = {
  code: "MT",
  name: "Malta",
  patterns: [
    p(EntityType.NATIONAL_ID, String.raw`\b\d{5,7}[MGAPLHBZ]\b`, null, "Maltese ID card — 5-7 digits + letter"),
    p(EntityType.IBAN, String.raw`\bMT\d{2}\s?[A-Z]{4}\s?\d{4}\s?\d{4}\s?[A-Z0-9]{4}\s?[A-Z0-9]{4}\s?[A-Z0-9]{4}\s?[A-Z0-9]{3}\b`, "iban", "Maltese IBAN — 4-char grouped"),
    p(EntityType.IBAN, String.raw`\bMT\d{2}[A-Z]{4}\d{5}[A-Z0-9]{18}\b`, "iban", "Maltese IBAN — compact"),
    p(EntityType.VAT, String.raw`\bMT[\s.]?\d{8}\b`, null, "Maltese VAT — MT + 8 digits"),
    p(EntityType.PHONE, String.raw`\b[79]\d{3}[\s\-]?\d{4}\b`, null, "Maltese phone — XXXX XXXX"),
    p(EntityType.PHONE, String.raw`\b[79]\d{7}\b`, null, "Maltese phone — compact"),
    p(EntityType.PHONE, String.raw`\+356\s?[79]\d{3}[\s\-]?\d{3,4}`, null, "Maltese international phone — +356"),
    p(EntityType.POSTAL_CODE, String.raw`\b[A-Z]{3}\s?\d{4}\b`, null, "Maltese postal code — XXX XXXX", ["kodiċi postali", "postcode", "address", "Address:", "Postal:"], true),
  ],
};

// ---------------------------------------------------------------------------
// Export all configs as a single Record
// ---------------------------------------------------------------------------

export const COUNTRY_CONFIGS: Record<string, CountryConfig> = {
  SHARED,
  NL,
  BE,
  DE,
  AT,
  CH,
  FR,
  DK,
  SE,
  NO,
  FI,
  IS,
  IT,
  ES,
  PT,
  LU,
  PL,
  IE,
  UK,
  BG,
  CY,
  CZ,
  SK,
  EE,
  LT,
  LV,
  HR,
  HU,
  RO,
  EL,
  SI,
  MT,
};
