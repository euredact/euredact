import { EntityType, DetectionSource, type Detection } from "../types.js";

const DATE_RE = /(?:0[1-9]|[12]\d|3[01])[/.\-](?:0[1-9]|1[0-2])[/.\-](?:19|20)\d{2}|(?:19|20)\d{2}[/.\-](?:0[1-9]|1[0-2])[/.\-](?:0[1-9]|[12]\d|3[01])/g;

const DOB_FIELD_NAMES = [
  "geboortedatum", "date_naissance", "date de naissance", "geburtsdatum",
  "dob", "birth_date", "birthdate", "date_of_birth",
  "fecha_nacimiento", "data_nascita", "born",
  "naissance", "geboren",
];

const JSON_KV = /"([^"]+?)"\s*:\s*"([^"]*?)"/g;

function detectJsonDob(text: string): Detection[] {
  const detections: Detection[] = [];
  JSON_KV.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = JSON_KV.exec(text)) !== null) {
    const key = m[1].toLowerCase().trim();
    const value = m[2];
    if (!DOB_FIELD_NAMES.some(kw => key.includes(kw))) continue;
    DATE_RE.lastIndex = 0;
    const dm = DATE_RE.exec(value);
    if (dm) {
      const valStart = m.index + m[0].indexOf(m[2]);
      const absStart = valStart + dm.index;
      const absEnd = absStart + dm[0].length;
      detections.push({
        entityType: EntityType.DOB,
        start: absStart,
        end: absEnd,
        text: text.slice(absStart, absEnd),
        source: DetectionSource.RULES,
        country: null,
        confidence: "high",
      });
    }
  }
  return detections;
}

function detectDelimiter(header: string): string | null {
  for (const delim of ["|", ";", "\t", ","]) {
    if ((header.match(new RegExp(delim.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "g")) || []).length >= 2) return delim;
  }
  return null;
}

function detectCsvDob(text: string): Detection[] {
  const detections: Detection[] = [];
  const lines = text.split("\n");
  if (lines.length < 2) return detections;
  const headerLine = lines[0];
  const delimiter = detectDelimiter(headerLine);
  if (!delimiter) return detections;
  const headers = headerLine.split(delimiter).map(h => h.trim().toLowerCase());
  if (headers.length < 2) return detections;
  const dobColumns: number[] = [];
  for (let i = 0; i < headers.length; i++) {
    if (DOB_FIELD_NAMES.some(kw => headers[i].includes(kw))) dobColumns.push(i);
  }
  if (dobColumns.length === 0) return detections;
  let offset = lines[0].length + 1;
  for (let li = 1; li < lines.length; li++) {
    const line = lines[li];
    if (!line.trim()) { offset += line.length + 1; continue; }
    const fields = line.split(delimiter);
    for (const colIdx of dobColumns) {
      if (colIdx >= fields.length) continue;
      const field = fields[colIdx];
      DATE_RE.lastIndex = 0;
      const dm = DATE_RE.exec(field);
      if (dm) {
        let fieldOffset = 0;
        for (let fi = 0; fi < colIdx; fi++) fieldOffset += fields[fi].length + delimiter.length;
        const absStart = offset + fieldOffset + dm.index;
        const absEnd = absStart + dm[0].length;
        detections.push({
          entityType: EntityType.DOB,
          start: absStart,
          end: absEnd,
          text: text.slice(absStart, absEnd),
          source: DetectionSource.RULES,
          country: null,
          confidence: "high",
        });
      }
    }
    offset += line.length + 1;
  }
  return detections;
}

/**
 * A Danish CPR number glued to a file name or column by "_" (rules-engine#195).
 * Searched from the literal "_" rather than as a pattern boundary, as in the
 * Python SDK, whose RE2 prefilter cannot run a lookaround.
 */
const UNDERSCORED_CPR = /_((?:0[1-9]|[12]\d|3[01])(?:0[1-9]|1[0-2])\d{6})(?![0-9A-Za-z])/g;

export function detectUnderscoredCpr(text: string): Detection[] {
  if (!text.includes("_")) return [];
  const out: Detection[] = [];
  for (const m of text.matchAll(UNDERSCORED_CPR)) {
    const start = m.index! + 1;
    out.push({
      entityType: EntityType.NATIONAL_ID, start, end: start + m[1].length, text: m[1],
      source: DetectionSource.RULES, country: "DK", confidence: "high",
    });
  }
  return out;
}

// ── Partial VIN and card numbers behind their label ────────────────────
// A port of the Python SDK's detect_partial_values (rules-engine#212); the
// comments there explain each piece.

const S = String.raw`[^\S\n]`;
const PARTIAL_CONNECTOR = [
  String.raw`end(?:ing|s)(?:${S}+(?:in|with))?`,
  String.raw`\(?${S}*(?:the${S}+)?(?:last|final)${S}+(?:four|five|six|seven|eight|[4-8])(?:${S}+(?:digits?|characters?|chars?))?${S}*\)?`,
  String.raw`endend(?:${S}+(?:auf|mit))?`, String.raw`endet${S}+(?:auf|mit)`, "endziffern?",
  String.raw`letzte[n]?${S}+(?:vier|fünf|sechs|acht|[4-8])${S}+(?:stellen|ziffern|zeichen)`,
  String.raw`se${S}+terminant${S}+par`, String.raw`finissant${S}+par`,
  String.raw`(?:les${S}+)?(?:quatre|cinq|six|huit|[4-8])${S}+derniers${S}+(?:chiffres|caractères)`,
  String.raw`eindigend${S}+op`, String.raw`eindigt${S}+op`,
  String.raw`(?:de${S}+)?laatste${S}+(?:vier|vijf|zes|acht|[4-8])${S}+(?:cijfers|tekens)`,
  String.raw`che${S}+termina${S}+(?:con|in)`, String.raw`terminante${S}+(?:con|in)`,
  String.raw`(?:le${S}+)?ultime${S}+(?:quattro|cinque|sei|otto|[4-8])${S}+(?:cifre|caratteri)`,
  String.raw`(?:que${S}+)?terminad[ao]${S}+e[nm]`, String.raw`que${S}+termina${S}+e[nm]`,
  String.raw`(?:los${S}+|os${S}+)?últimos${S}+(?:cuatro|quatro|cinco|seis|ocho|oito|[4-8])${S}+(?:dígitos|cifras|caracteres)`,
  String.raw`kończąc[a-ząćęłńóśźż]*${S}+się${S}+na`,
  String.raw`(?:der|som)${S}+(?:ender|slutter|slutar)${S}+på`,
].join("|");
const PARTIAL_MASK = String.raw`(?:(?:[*•]{3,}|[xX]{4}|…)[ \-]?){1,4}`;
const PARTIAL_AFTER_CONNECTOR = new RegExp(
  String.raw`(?<![A-Za-zÀ-ÿ])(?:${PARTIAL_CONNECTOR})${S}*:?${S}*(?:\*\*)?(${PARTIAL_MASK})?([0-9A-Za-z]{0,4}[0-9]{4})(?![0-9A-Za-z])`,
  "gi",
);
const CONNECTOR_LAST_WORDS = new Set((
  "ending ends in with four five six seven eight 4 5 6 7 8 digit digits"
  + " character characters char chars endend auf mit endziffer endziffern stellen"
  + " ziffern zeichen par chiffres caractères op cijfers tekens con cifre"
  + " caratteri en em dígitos cifras caracteres na på"
).split(" "));
const FOUR_DIGITS = /[0-9][0-9][0-9][0-9](?![0-9])/g;
const PARTIAL_AFTER_MASK = new RegExp(String.raw`(${PARTIAL_MASK})([0-9]{4})(?![0-9])`, "g");
const PARTIAL_LABEL = new RegExp(
  String.raw`(?<![A-Za-zÀ-ÿ])(?:(vin|fin|ch[aâ]ss?is[a-zà-ÿ]*|fahrgestell[a-z.\-]*`
  + String.raw`|fahrzeug-?identifizierungsnummer|telaio|bastidor)`
  + String.raw`|([a-zà-ÿ]*(?:card|carte|karte|kaart|carta|tarjeta|cartão|karta|kort)(?:s|n)?`
  + String.raw`|visa|mastercard|maestro|amex|american${S}+express|cb|pinpas|bankpas))(?![A-Za-zÀ-ÿ])`,
  "gi",
);
const PARTIAL_GAP_STOP = /(?<![A-Za-zÀ-ÿ])(?:period|year|month|quarter|week|jahr|monat|quartal|année|mois|trimestre|periode|période|exercice|anno|mese|año|mes|ano)/i;
const MASKED_PAN = new RegExp(
  String.raw`(?:(?:[*•]{4}|[xX]{4})[ \-]{0,2}(?:[*•]{4}|[xX]{4})[ \-]{0,2}(?:[*•]{4}|[xX]{4})[ \-]{0,2}`
  + String.raw`|[0-9]{4}[ \-]{1,2}(?:[0-9]{2}[*•xX]{2}|[*•xX]{4,6})(?:[ \-]{1,2}[*•xX]{4})?[ \-]{1,2})[0-9]{4}(?![0-9])`,
  "g",
);
const VIN_PARTIAL = /^[A-HJ-NPR-Z0-9]{0,4}[0-9]{4}$/;
const MASKED_HEAD = /(?:[A-Z]{2}[0-9]{2}|[*•xX])[ \-]{0,2}$/;
const ASCII_ALNUM = /[0-9A-Za-z]/;
const LETTER = /\p{L}/u;

function partialType(text: string, at: number, value: string): EntityType | null {
  const window = text.slice(Math.max(text.lastIndexOf("\n", at - 1) + 1, at - 60), at);
  let m: RegExpExecArray | null = null;
  for (const x of window.matchAll(PARTIAL_LABEL)) m = x;
  if (m === null) return null;
  const gap = window.slice(m.index! + m[0].length);
  if (PARTIAL_GAP_STOP.test(gap)) return null;
  if (m[1]) {
    const label = m[1];
    if ((label.toLowerCase() === "vin" || label.toLowerCase() === "fin") && label !== "VIN" && label !== "FIN") return null;
    if (gap.length > 30 || !VIN_PARTIAL.test(value)) return null;
    return EntityType.VIN;
  }
  if (gap.length > 45 || !/^[0-9]{4}$/.test(value)) return null;
  return EntityType.CREDIT_CARD;
}

function maskStartsHere(text: string, at: number): boolean {
  if (at > 0 && (ASCII_ALNUM.test(text[at - 1]) || "*•…".includes(text[at - 1]))) return false;
  return !MASKED_HEAD.test(text.slice(Math.max(0, at - 6), at));
}

function wordBeforeValue(text: string, at: number, stop: number): string {
  let i = at;
  while (i > stop && at - i < 4 && ASCII_ALNUM.test(text[i - 1])) i--;
  while (i > stop) {
    if (text[i - 1] === "x" || text[i - 1] === "X") {
      let k = i;
      while (k > stop && (text[k - 1] === "x" || text[k - 1] === "X")) k--;
      if (i - k < 3) break;
      i = k;
    } else if ("*•… -:)\t\u00a0\u202f".includes(text[i - 1])) {
      i--;
    } else {
      break;
    }
  }
  let j = i;
  while (j > stop && LETTER.test(text[j - 1])) j--;
  if (j === i && i > stop && "45678".includes(text[i - 1])
      && (i < 2 || !ASCII_ALNUM.test(text[i - 2]))) j--;
  return text.slice(j, i).toLowerCase();
}

export function detectPartialValues(text: string): Detection[] {
  const found = new Map<number, Detection>();
  const add = (start: number, end: number, entityType: EntityType): void => {
    const prev = found.get(start);
    if (prev === undefined || prev.end < end) {
      found.set(start, {
        entityType, start, end, text: text.slice(start, end),
        source: DetectionSource.RULES, country: null, confidence: "high",
      });
    }
  };
  for (const d of text.matchAll(FOUR_DIGITS)) {
    const dStart = d.index!, dEnd = dStart + 4;
    const window = Math.max(text.lastIndexOf("\n", dStart - 1) + 1, dStart - 100);
    if (!CONNECTOR_LAST_WORDS.has(wordBeforeValue(text, dStart, window))) continue;
    for (const m of text.slice(window, dEnd + 1).matchAll(PARTIAL_AFTER_CONNECTOR)) {
      if (window + m.index! + m[0].length !== dEnd) continue;
      const entityType = partialType(text, window + m.index!, m[2]);
      if (entityType !== null) {
        add(dEnd - m[2].length - (m[1]?.length ?? 0), dEnd, entityType);
      }
      break;
    }
  }
  if (text.includes("***") || text.includes("•••") || text.includes("…")
      || text.includes("xxxx") || text.includes("XXXX")) {
    for (const m of text.matchAll(PARTIAL_AFTER_MASK)) {
      const at = m.index!;
      if (maskStartsHere(text, at) && partialType(text, at, m[2]) === EntityType.CREDIT_CARD) {
        add(at, at + m[0].length, EntityType.CREDIT_CARD);
      }
    }
    for (const m of text.matchAll(MASKED_PAN)) {
      const at = m.index!;
      if (maskStartsHere(text, at)) {
        add(at, at + m[0].length, EntityType.CREDIT_CARD);
      }
    }
  }
  return [...found.values()].sort((a, b) => a.start - b.start);
}

export function detectStructuralDob(text: string): Detection[] {
  return [...detectJsonDob(text), ...detectCsvDob(text)];
}
