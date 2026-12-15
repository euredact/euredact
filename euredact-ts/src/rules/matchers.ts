import { nextCodePoint } from "./codepoints.js";
import type { CountryConfig, PatternDef } from "../types.js";
import { VALIDATORS } from "./validators.js";

/** Custom validators that have thrown, so each warns once. */
const warnedValidators = new WeakSet<object>();

/**
 * A custom pattern's own validator, failing closed (rules-engine#216): one
 * that throws keeps the match, as a BIC registry that throws does
 * (rules-engine#152). It warns once per validator, not once per match.
 */
function runCustomValidator(patternDef: PatternDef, text: string): boolean {
  const validator = patternDef.validator as (value: string) => unknown;
  try {
    return Boolean(validator(text));
  } catch (err) {
    if (!warnedValidators.has(validator)) {
      warnedValidators.add(validator);
      // eslint-disable-next-line no-console -- n8n's linter (rules-engine#286): the SDK's documented warning; the n8n node's build drops console calls
      console.warn(`[euredact] the validator of custom pattern ${JSON.stringify(String(patternDef.entityType))} `
        + `threw ${String(err)}; its matches are kept and masked`);
    }
    return true;
  }
}
import type { RawMatch } from "./suppressors.js";

export type { RawMatch };

// Python's \b is Unicode-aware and JavaScript's is ASCII-only, even with the
// `u` flag. The Python engine rewrites each \b by what sits next to it
// (matchers.py, _ascii_word_boundaries): next to a digit, an ASCII lookaround,
// which is what \b already is here; next to anything else, its own Unicode \b.
// This SDK kept the ASCII \b there, so it found a boundary inside a word at
// every non-ASCII letter: a VIN in "VERLÄNGERUNGSVERFAHREN", a Swedish plate
// in "DOWÓDCA 114" (rules-engine#224). The rewrite below reads every \b as
// Python does.
const ASCII_WORD = "0-9A-Za-z_";
/** Python's Unicode \w: letters, numbers and the underscore. */
const UNICODE_WORD = String.raw`[\p{L}\p{N}_]`;
const UNICODE_BOUNDARY = `(?:(?<=${UNICODE_WORD})(?!${UNICODE_WORD})|(?<!${UNICODE_WORD})(?=${UNICODE_WORD}))`;

/** Does the pattern element starting at `source[i]` match only digits? */
function digitOnlyElement(source: string, i: number): boolean {
  if (source.startsWith(String.raw`\d`, i)) return true;
  if (i >= source.length || source[i] !== "[") return false;
  const close = source.indexOf("]", i + 1);
  if (close < 0) return false;
  const body = source.slice(i + 1, close);
  return body.length > 0 && !body.startsWith("^") && [...body].every((c) => /[0-9]/.test(c) || c === "-");
}

/** Looking left from `source[i]`, skip a quantifier and test the element. */
function precedingElementIsDigits(source: string, i: number): boolean {
  let j = i - 1;
  if (j >= 0 && source[j] === "}") {
    const brace = source.lastIndexOf("{", j);
    if (brace < 0) return false;
    j = brace - 1;
  } else if (j >= 0 && "+*?".includes(source[j])) {
    j -= 1;
  }
  if (j < 0) return false;
  if (source[j] === "]") {
    const open = source.lastIndexOf("[", j);
    return open >= 0 && digitOnlyElement(source, open);
  }
  return j >= 1 && source[j - 1] === "\\" && source[j] === "d";
}

/**
 * `pattern` with each \b read as the Python engine reads it. Escaped
 * backslashes and character classes, where \b is a backspace, are skipped.
 */
export function pythonWordBoundaries(pattern: string): string {
  let out = "";
  let inClass = false;
  for (let i = 0; i < pattern.length;) {
    const ch = pattern[i];
    if (ch === "\\" && i + 1 < pattern.length) {
      if (pattern[i + 1] === "b" && !inClass) {
        if (digitOnlyElement(pattern, i + 2)) out += `(?<![${ASCII_WORD}])`;
        else if (precedingElementIsDigits(pattern, i)) out += `(?![${ASCII_WORD}])`;
        else out += UNICODE_BOUNDARY;
      } else {
        out += pattern.slice(i, i + 2);
      }
      i += 2;
      continue;
    }
    if (ch === "[") inClass = true;
    else if (ch === "]") inClass = false;
    out += ch;
    i += 1;
  }
  return out;
}

interface CompiledPattern {
  regex: RegExp;
  patternDef: PatternDef;
  countryCode: string;
}

export class MultiPatternMatcher {
  private patterns: CompiledPattern[] = [];
  private compiled = false;

  addPattern(patternDef: PatternDef, countryCode: string): void {
    const regex = new RegExp(pythonWordBoundaries(patternDef.pattern), "gu");
    this.patterns.push({ regex, patternDef, countryCode });
    this.compiled = false;
  }

  /** Drop every pattern added under `countryCode` as `entityType`; how many were. */
  removePatterns(countryCode: string, entityType: string): number {
    const before = this.patterns.length;
    this.patterns = this.patterns.filter((p) => !(p.countryCode === countryCode && p.patternDef.entityType === entityType));
    this.compiled = false;
    return before - this.patterns.length;
  }

  /** The patterns added under `countryCode`, in the order they were added. */
  patternsOf(countryCode: string): PatternDef[] {
    return this.patterns.filter((p) => p.countryCode === countryCode).map((p) => p.patternDef);
  }

  addCountry(config: CountryConfig): void {
    for (const pdef of config.patterns) {
      const regex = new RegExp(pythonWordBoundaries(pdef.pattern), "gu");
      this.patterns.push({ regex, patternDef: pdef, countryCode: config.code });
    }
    this.compiled = false;
  }

  compile(): void {
    this.compiled = true;
  }

  /**
   * Scan text against patterns.
   *
   * `countryCodes` restricts which patterns run. **The engine never passes
   * it.** Generation is country-blind by contract — see
   * `RuleEngine.generateCandidates` and `src/__tests__/inference.ts` — because
   * gating generation on the caller's declared country caused silent misses.
   * The parameter is kept for a future opt-in fast mode, which would be the
   * only caller permitted to trade recall for speed.
   */
  scan(text: string, countryCodes: Set<string> | null = null): RawMatch[] {
    if (!this.compiled) this.compile();
    const matches: RawMatch[] = [];
    for (const { regex, patternDef, countryCode } of this.patterns) {
      if (countryCodes !== null && !countryCodes.has(countryCode)) continue;
      regex.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = regex.exec(text)) !== null) {
        matches.push({
          start: m.index,
          end: m.index + m[0].length,
          text: m[0],
          patternDef,
          countryCode,
        });
        // Step past a zero-length match by a whole code point. Under the u
        // flag an index inside a surrogate pair snaps back to its start, so
        // lastIndex++ before an emoji repeated the same empty match until the
        // process ran out of memory (rules-engine#151).
        if (m[0].length === 0) regex.lastIndex = nextCodePoint(text, regex.lastIndex);
      }
    }
    return matches;
  }

  validate(match: RawMatch): boolean {
    if (match.patternDef.validator === null) return true;
    if (typeof match.patternDef.validator === "function") {
      return runCustomValidator(match.patternDef, match.text);
    }
    const validator = VALIDATORS[match.patternDef.validator];
    if (!validator) return true;
    return validator(match.text);
  }
}
