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
      console.warn(`[euredact] the validator of custom pattern ${JSON.stringify(String(patternDef.entityType))} `
        + `threw ${String(err)}; its matches are kept and masked`);
    }
    return true;
  }
}
import type { RawMatch } from "./suppressors.js";

export type { RawMatch };

interface CompiledPattern {
  regex: RegExp;
  patternDef: PatternDef;
  countryCode: string;
}

export class MultiPatternMatcher {
  private patterns: CompiledPattern[] = [];
  private compiled = false;

  addPattern(patternDef: PatternDef, countryCode: string): void {
    const regex = new RegExp(patternDef.pattern, "gu");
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
      // Convert Python-style \b word boundaries — JS handles them natively
      // But we need the 'u' flag for Unicode support
      const regex = new RegExp(pdef.pattern, "gu");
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
