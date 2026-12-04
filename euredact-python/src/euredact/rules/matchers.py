"""Multi-pattern matcher with Aho-Corasick acceleration.

Patterns with a literal prefix (e.g., "BE", "NL", "+31", "06") are indexed
in an Aho-Corasick automaton. On each scan, the automaton finds prefix hits
in O(text_length), then only the matching regexes run on small windows around
each hit — avoiding full-text scans for ~20 prefix-indexed patterns.

Patterns without an extractable prefix run as sequential regex (unavoidable).

Falls back gracefully to sequential-only if pyahocorasick is not installed.
"""

from __future__ import annotations

import contextlib
import os
import re
import sys
import threading
import warnings
from dataclasses import dataclass
from typing import Any, Iterator

from euredact.rules.countries._base import CountryConfig, PatternDef
from euredact.rules.validators import VALIDATORS

try:
    import ahocorasick
    _HAS_AC = True
except ImportError:
    _HAS_AC = False

try:
    import re2 as _re2
    _HAS_RE2 = True
except ImportError:
    _HAS_RE2 = False



@dataclass(frozen=True)
class RawMatch:
    """A raw pattern match before validation."""

    start: int
    end: int
    text: str
    pattern_def: PatternDef
    country_code: str


# How far past a prefix hit the AC path lets a pattern match. Any pattern that
# can match further than this must not be prefix-indexed — see _build_ac.
_AC_WINDOW = 200

# RE2 prefilter geometry. The automaton is asked which patterns match inside a
# sliding window rather than the whole text: over a long document nearly every
# pattern matches *somewhere*, so a whole-document question stops filtering
# (measured: 2.48x on a 188-char document decaying to 1.11x at 12 KB).
#
# The window only decides *which* patterns are worth running. Each surviving
# pattern is then run over the whole text, so the result is exactly what the
# sequential path produces — this path skips patterns, it never re-cuts spans.
# Restricting each pattern to its window instead is measurably faster (3.21x vs
# 2.70x on real documents) but diverges from the sequential path on 44 matches,
# which is not worth a third set of scan semantics.
_RE2_WINDOW = 1024
_RE2_OVERLAP = 256

# The memory RE2 may give the prefilter's DFA. At the default 8 MB the union of
# ~345 patterns ran out of DFA states and RE2 fell back to its slower matcher:
# the per-window pass cost 0.5 ms on a short record and 8 ms on a 3,450-character
# document, and made [fast] slower than no accelerator at all. At 64 MB it costs
# 0.01 and 0.2 ms (rules-engine#176). It is a ceiling, not an allocation: RE2
# builds states as the texts need them.
_RE2_MAX_MEM = 64 << 20


@contextlib.contextmanager
def _silence_stderr() -> Iterator[None]:
    """Suppress RE2's rejection logging for the duration of the block.

    RE2 reports patterns it cannot compile by writing to file descriptor 2 from
    C++, which ``contextlib.redirect_stderr`` cannot intercept. Those
    rejections are expected and handled — the pattern falls back to Python's
    engine — so surfacing eleven alarming-looking parse errors on first use
    would be noise, and wrong.

    Only wraps one-time automaton construction, never a scan.
    """
    sys.stderr.flush()
    saved_fd = os.dup(2)
    devnull_fd = os.open(os.devnull, os.O_WRONLY)
    try:
        os.dup2(devnull_fd, 2)
        yield
    finally:
        os.dup2(saved_fd, 2)
        os.close(devnull_fd)
        os.close(saved_fd)


# Python's \b is Unicode-aware: a Cyrillic or accented letter counts as a word
# character, so "\b\d{10}\b" does not match the digits in "ЕГН7523169263". JS's
# \b is ASCII-only, so Node matched and redacted exactly those cases and Python
# did not — five of five, across the alphabets this engine targets.
#
# Which rule is "right" is arguable: Python's is self-consistent, JS's is
# script-dependent. But for a redaction tool the argument is settled by the
# failure direction. Python's principled rule leaves a national ID glued to a
# non-ASCII letter unredacted; JS's limitation catches it.
#
# So \b is rewritten at compile time rather than in 303 pattern sources.
# re.ASCII is not usable: it would also narrow \w, breaking Unicode e-mail local
# parts, which are deliberately supported.
#
# The rewrite is chosen per boundary, by what sits next to it.
#
# **Next to a digit** — the ASCII reading alone is *exactly* the union of both
# readings, because a Unicode letter is never an ASCII word character, so the
# ASCII branch already succeeds everywhere the Unicode branch does. One
# lookaround replaces a three-way alternation.
#
# **Anything else** — plain \b, which is what "Mail: αλέξης@example.gr" needs:
# α is not an ASCII word character, so an ASCII-only boundary would refuse to
# start the match and the address would go unredacted.
#
# An earlier version applied the three-branch union everywhere. It was correct
# but cost 1.8x on short records and 2.8x on real documents, and its ASCII branch
# manufactured boundaries *inside* words at non-ASCII letters — truncating
# "@Ciarán" to "@Ciar" and typing the fragment "FICIAIRES" of "BÉNÉFICIAIRES" as
# a national ID. Choosing per boundary is both faster and cleaner.
_ASCII_WORD = "0-9A-Za-z_"


def _digit_only_element(source: str, i: int) -> bool:
    """Does the pattern element starting at *source[i]* match only digits?"""
    if source.startswith(r"\d", i):
        return True
    if i >= len(source) or source[i] != "[":
        return False
    close = source.find("]", i + 1)
    if close < 0:
        return False
    body = source[i + 1:close]
    return bool(body) and not body.startswith("^") and all(
        c.isdigit() or c == "-" for c in body
    )


def _preceding_element_is_digits(source: str, i: int) -> bool:
    """Looking left from *source[i]*, skip a quantifier and test the element."""
    j = i - 1
    if j >= 0 and source[j] == "}":
        brace = source.rfind("{", 0, j)
        if brace < 0:
            return False
        j = brace - 1
    elif j >= 0 and source[j] in "+*?":
        j -= 1
    if j < 0:
        return False
    if source[j] == "]":
        open_ = source.rfind("[", 0, j)
        return open_ >= 0 and _digit_only_element(source, open_)
    return j >= 1 and source[j - 1] == "\\" and source[j] == "d"


def _ascii_word_boundaries(pattern: str, before: str = f"(?<![{_ASCII_WORD}])",
                           after: str = f"(?![{_ASCII_WORD}])") -> str:
    """Rewrite each ``\b`` in *pattern* per the reasoning above.

    *before* and *after* are what a boundary next to digits becomes; the RE2
    prefilter passes forms without lookaround (:data:`_RE2_DIGITS_START`).

    Skips escaped backslashes and character classes, where ``\b`` means a
    backspace rather than a boundary. Neither occurs in the shipped patterns
    today; the scan is here so that adding one cannot silently corrupt it.
    """
    out: list[str] = []
    i = 0
    in_class = False
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\" and i + 1 < len(pattern):
            if pattern[i + 1] == "b" and not in_class:
                if _digit_only_element(pattern, i + 2):
                    out.append(before)
                elif _preceding_element_is_digits(pattern, i):
                    out.append(after)
                else:
                    out.append(r"\b")
            else:
                out.append(pattern[i:i + 2])
            i += 2
            continue
        if ch == "[":
            in_class = True
        elif ch == "]":
            in_class = False
        out.append(ch)
        i += 1
    return "".join(out)


def _max_match_width(pattern: str) -> int:
    """Longest string *pattern* can match, or a huge number if unbounded.

    Uses the stdlib parser rather than inspecting the source, so quantifiers,
    alternation and nesting are all accounted for. Anything that cannot be
    analysed is treated as unbounded, which is the safe direction: the pattern
    falls back to a full scan rather than being silently windowed.
    """
    try:
        import re._parser as _parser  # Python 3.11+
    except ImportError:  # pragma: no cover - older interpreters
        import sre_parse as _parser  # type: ignore[no-redef]
    try:
        return int(_parser.parse(pattern).getwidth()[1])
    except Exception:  # noqa: BLE001 - an unparseable pattern is treated as unbounded
        return _AC_WINDOW + 1


def _extract_literal_prefix(pattern: str) -> str | None:
    """Extract a literal prefix (>= 2 chars) from a regex pattern, skipping \\b."""
    prefix: list[str] = []
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\" and i + 1 < len(pattern) and pattern[i + 1] == "b":
            i += 2
            continue
        if ch in r"\[](){}*+?|^$.":
            break
        prefix.append(ch)
        i += 1
    result = "".join(prefix)
    return result if len(result) >= 2 else None


@dataclass(frozen=True)
class _ScanPlan:
    """Everything a scan reads, frozen together as one swappable unit.

    Scans run without the engine lock so that concurrent ``detect()`` calls do
    not serialise. That is only safe if the structures they read never change
    underneath them, so :meth:`MultiPatternMatcher.compile` builds a whole new
    plan and publishes it with a single attribute assignment. A scan reads the
    reference once and keeps using that plan even if a pattern is registered
    mid-scan — it sees the pattern set as of before or after the registration,
    never a half-rebuilt mixture of the two.

    Rebuilding these lists in place is what the old code did, and a scan racing
    it could zip a fresh ``_re2_slot`` against a stale ``_patterns``, truncate
    to the shorter one, and silently skip patterns — dropping detections with
    no error raised.
    """

    patterns: tuple[tuple[re.Pattern[str], PatternDef, str], ...]
    re2_set: object | None
    # Parallel to `patterns`: the automaton index for a pattern the prefilter
    # covers, or None for one that must always run. Keeping it parallel means
    # the scan emits matches in pattern-registration order, which deduplication
    # relies on to break ties the same way every path does.
    re2_slot: tuple[int | None, ...]
    ac_automaton: object | None
    # For each AC entry: patterns sharing that literal prefix.
    ac_patterns: tuple[tuple[tuple[re.Pattern[str], PatternDef, str], ...], ...]
    ac_prefix_lens: tuple[int, ...]
    # Patterns without an extractable prefix (always scanned sequentially).
    no_prefix: tuple[tuple[re.Pattern[str], PatternDef, str], ...]


def _strip_lookarounds(pattern: str) -> str | None:
    """*pattern* with every lookahead and lookbehind group removed.

    Escapes and character classes are skipped over, so a literal "(" inside
    "[(]" or "\\(" is not taken for a group. Returns None when a lookaround is
    quantified ("(?=x)?"), where removal would leave a dangling quantifier.
    """
    out: list[str] = []
    i, n = 0, len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\":
            out.append(pattern[i:i + 2])
            i += 2
            continue
        if ch == "[":
            j = i + 1
            if j < n and pattern[j] == "^":
                j += 1
            if j < n and pattern[j] == "]":
                j += 1
            while j < n and pattern[j] != "]":
                j += 2 if pattern[j] == "\\" else 1
            out.append(pattern[i:j + 1])
            i = j + 1
            continue
        if pattern.startswith(("(?=", "(?!", "(?<=", "(?<!"), i):
            depth, j = 0, i
            while j < n:
                c = pattern[j]
                if c == "\\":
                    j += 2
                    continue
                if c == "[":
                    j += 1
                    if j < n and pattern[j] == "^":
                        j += 1
                    if j < n and pattern[j] == "]":
                        j += 1
                    while j < n and pattern[j] != "]":
                        j += 2 if pattern[j] == "\\" else 1
                    j += 1
                    continue
                if c == "(":
                    depth += 1
                elif c == ")":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            if j >= n:
                return None
            if j + 1 < n and pattern[j + 1] in "?*+{":
                return None
            i = j + 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


#: Serialises re2 prefilter builds across the process; see _build_re2.
_RE2_BUILD_LOCK = threading.Lock()

#: The start of a lookahead or lookbehind group, outside a character class or
#: an escape is not distinguished here: a false hit only costs the stripping
#: pass, which leaves a pattern without one unchanged.
_HAS_LOOKAROUND = re.compile(r"\(\?<?[=!]")


def _fold_char(ch: str) -> str:
    """The ASCII stand-in the RE2 prefilter sees for one character.

    Chosen from the predicates Python's ``re`` uses on ``str`` patterns, so
    that RE2's ASCII ``\\s``, ``\\d``, ``\\w`` and ``\\b`` agree with Python's
    Unicode ones on the folded text: whitespace becomes " ", a decimal digit
    "0", any other word character "a". Anything else is left as it is.

    Two exceptions within ASCII: the vertical tab and the separators
    ``\x1c``-``\x1f`` are Python whitespace and not RE2's, so they become " "
    too; a value broken by vertical tabs, as text extracted from Word often
    is, was skipped by the prefilter (rules-engine#159). A letter Python's
    case-insensitive matching equates with an ASCII one (the Kelvin sign with
    "k", "ſ" with "s", "ı" with "i") becomes that letter, and a lone surrogate,
    which RE2 cannot be handed at all, becomes "?" (it raised
    ``UnicodeEncodeError``).
    """
    if ch in _ODD_ASCII_SPACE:
        return " "
    if ch.isascii():
        return ch
    if "\ud800" <= ch <= "\udfff":
        return "?"
    if ch.isspace():
        return " "
    if ch.isdecimal():
        return "0"
    for case in (ch.lower(), ch.upper()):
        if len(case) == 1 and case.isascii() and case.isalpha():
            return case
    if ch.isalnum():
        return "a"
    return ch


class _FoldTable(dict):
    """A ``str.translate`` table that fills itself in, one code point at a time."""

    def __missing__(self, cp: int) -> str:
        folded = self[cp] = _fold_char(chr(cp))
        return folded


_FOLD = _FoldTable()


#: Negated class bodies that agree on folded text: "not a letter" and
#: "horizontal whitespace" (the "^" included).
_NEGATED_CLASSES_RE2_SAFE = frozenset({"^\\W\\d_", "^\\S\\r\\n"})

#: ASCII characters Python's ``\s`` matches and RE2's does not.
_ODD_ASCII_SPACE = frozenset("\x0b\x1c\x1d\x1e\x1f")
_HAS_ODD_ASCII_SPACE = re.compile("[\x0b\x1c-\x1f]")


def _fold_for_re2(text: str) -> str:
    """*text* as the RE2 prefilter reads it; see :func:`_fold_char`."""
    if text.isascii() and not _HAS_ODD_ASCII_SPACE.search(text):
        return text
    return text.translate(_FOLD)


_CLASS_ESCAPES = frozenset("dDwWsSbB")


def _class_ranges(body: str) -> list[tuple[int, int]]:
    """The literal members of a character class *body*, as code-point ranges.

    Class escapes (``\\d``, ``\\w``, ``\\s`` and their negations) are left out:
    their folded forms are ASCII classes RE2 reads as Python does.
    """
    chars: list[int | None] = []
    i = 0
    while i < len(body):
        ch = body[i]
        if ch == "\\" and i + 1 < len(body):
            esc = body[i + 1]
            if esc in "ux":
                width = 4 if esc == "u" else 2
                try:
                    chars.append(int(body[i + 2:i + 2 + width], 16))
                except ValueError:
                    chars.append(None)
                i += 2 + width
                continue
            chars.append(None if esc in _CLASS_ESCAPES else ord(
                {"t": "\t", "n": "\n", "r": "\r", "f": "\f", "v": "\v"}.get(esc, esc)))
            i += 2
            continue
        chars.append(-1 if ch == "-" else ord(ch))
        i += 1
    ranges: list[tuple[int, int]] = []
    j = 0
    while j < len(chars):
        lo = chars[j]
        if (lo is not None and lo >= 0 and j + 2 < len(chars) and chars[j + 1] == -1
                and chars[j + 2] is not None and chars[j + 2] >= 0):
            ranges.append((lo, chars[j + 2]))
            j += 3
            continue
        if lo is not None:
            ranges.append((ord("-"), ord("-")) if lo == -1 else (lo, lo))
        j += 1
    return ranges


def _stand_ins(body: str) -> str:
    """The folded characters a class's members become, escaped for a class.

    Every character the class accepts in Python must be accepted, folded, by
    RE2; ASCII members fold to themselves except the odd spaces.
    """
    found: set[str] = set()
    for lo, hi in _class_ranges(body):
        for cp in range(max(lo, 0), hi + 1):
            ch = chr(cp)
            if ch.isascii() and ch not in _ODD_ASCII_SPACE:
                continue
            folded = _fold_char(ch)
            if folded != ch:
                found.add(folded)
    return "".join(re.escape(c) for c in sorted(found))


#: The ASCII word characters :func:`_fold_char` makes of non-ASCII ones that
#: are not decimal digits: "a" for most, and the three letters case folding
#: reaches (ı -> I, ſ -> S, K -> k). A test recomputes it over all of Unicode.
_FOLDED_WORD_STAND_INS = "ISak"

#: A digit boundary for the RE2 prefilter, without lookaround. The engine reads
#: ``\b`` next to a digit as "no ASCII word character there", so "é123456789"
#: matches ``\b\d{9}\b``. On folded text the "é" is an "a", so the class also
#: accepts every stand-in a non-ASCII letter becomes. Stripping the lookaround
#: instead left a bare ``\d{9}``, which passed the prefilter on any longer
#: number: 2.5 times the candidates (rules-engine#176). The start or end of a
#: window counts as a boundary; these are RE2 syntax, where ``\z`` is the end.
_RE2_DIGITS_START = f"(?:^|[^{_ASCII_WORD}]|[{_FOLDED_WORD_STAND_INS}])"
_RE2_DIGITS_END = f"(?:\\z|[^{_ASCII_WORD}]|[{_FOLDED_WORD_STAND_INS}])"

#: Placeholders for the two, put in before :func:`_for_re2` and replaced after
#: it. _for_re2 refuses a negated class it does not know (a custom "[^ ]" can
#: reject a stand-in, rules-engine#159); this one is safe only together with
#: its stand-in alternative, so it must not be judged on its own.
_DIGITS_START_MARK, _DIGITS_END_MARK = "\x01", "\x02"

def _digit_boundaries(source: str | None) -> str | None:
    """*source* from :func:`_for_re2` with the boundary placeholders filled in.

    The forms consume the character they look at, so they stand only at the
    very start or end of the pattern. A boundary inside it would take the
    character the next element needs; there it is dropped, which only widens
    the match.
    """
    if source is None:
        return None
    head = tail = ""
    if source.startswith(_DIGITS_START_MARK):
        head, source = _RE2_DIGITS_START, source[len(_DIGITS_START_MARK):]
    if source.endswith(_DIGITS_END_MARK):
        tail, source = _RE2_DIGITS_END, source[:-len(_DIGITS_END_MARK)]
    return head + source.replace(_DIGITS_START_MARK, "").replace(_DIGITS_END_MARK, "") + tail


#: A decimal digit other than 0-9; Python's ``\d`` is Unicode.
_NON_ASCII_DIGIT = re.compile(r"(?![0-9])\d")


def _for_re2(pattern: str) -> str | None:
    """*pattern* for the RE2 prefilter, which reads folded text.

    RE2 reads ``\\d``, ``\\s``, ``\\w`` and ``\\b`` as ASCII; Python reads them as
    Unicode. Given the source and the text unchanged, the prefilter matched
    less than the pattern it filters for and skipped it: "06\\xa012\\xa034\\xa056\\xa078",
    a French phone written with the no-break spaces of French digit grouping,
    was redacted without ``[fast]`` and left in the text with it
    (rules-engine#150). Spelling Python's classes out for RE2 instead made the
    Set too large to compile.

    So the prefilter reads folded text (:func:`_fold_for_re2`), on which RE2's
    ASCII classes are Python's, and the pattern is folded the same way: a
    non-ASCII literal becomes its stand-in, and a character class also accepts
    the stand-ins its members fold to. Both only widen the match,
    which is the safe direction for a prefilter. ``\\uXXXX`` and ``\\xXX`` escapes
    are read as the character they name. Returns None for an escape it cannot
    read, and that pattern always runs.
    """
    out: list[str] = []
    i, n = 0, len(pattern)
    in_class = False
    class_start = 0
    while i < n:
        ch = pattern[i]
        if ch == "\\" and i + 1 < n:
            esc = pattern[i + 1]
            literal = None
            if esc == "u":
                literal, i = pattern[i + 2:i + 6], i + 6
            elif esc == "x":
                literal, i = pattern[i + 2:i + 4], i + 4
            else:
                out.append(pattern[i:i + 2])
                i += 2
                continue
            try:
                ch = chr(int(literal, 16))
            except ValueError:
                return None
            if ch.isascii():
                out.append(re.escape(ch))
                continue
        elif ch == "[" and not in_class:
            in_class, class_start = True, len(out)
            class_src = i + 1
            out.append(ch)
            i += 1
            if i < n and pattern[i] == "^":
                out.append("^")
                i += 1
            if i < n and pattern[i] == "]":
                out.append("\\]")
                i += 1
            continue
        elif ch == "]" and in_class:
            in_class = False
            negated = out[class_start + 1:class_start + 2] == ["^"]
            # A negated class with members of its own can refuse a stand-in
            # Python's text never had: "[^A-Za-z ]" rejects the "a" an "é"
            # becomes. Only the two forms that read folded text exactly as
            # Python reads the original are kept; any other negated class
            # makes the pattern run without a prefilter (rules-engine#159).
            if negated and pattern[class_src:i] not in _NEGATED_CLASSES_RE2_SAFE:
                return None
            if not negated:
                # Only the stand-ins this class's own members fold to: a letter
                # range gains "a", not also "0" and " ", which let a letter
                # class accept digits and spaces (rules-engine#176). An ASCII
                # class can need one too: "[\x00-\x1f]" accepts a vertical tab,
                # which folds to " ".
                out.append(_stand_ins(pattern[class_src:i]))
            out.append(ch)
            i += 1
            continue
        else:
            i += 1
        if ch.isascii():
            out.append(ch)
        elif in_class:
            out.append(ch)
        else:
            folded = _fold_char(ch)
            out.append(re.escape(folded) if folded != ch else ch)
    return "".join(out)


#: Custom validators that have raised, by id, so each warns once.
_warned_validators: set[int] = set()


def _run_custom_validator(pattern_def: PatternDef, text: str) -> bool:
    """A custom pattern's own validator, failing closed (rules-engine#216).

    A validator that raises keeps the match, as a BIC registry that raises
    does (rules-engine#152): a broken filter must not leave values in the clear.
    It warns once per validator, not once per match.
    """
    validator = pattern_def.validator
    try:
        return bool(validator(text))  # type: ignore[operator]
    except Exception as exc:  # noqa: BLE001 - a broken validator must not break detection
        if id(validator) not in _warned_validators:
            _warned_validators.add(id(validator))
            warnings.warn(
                f"the validator of custom pattern {pattern_def.entity_type!r} raised "
                f"{exc!r}; its matches are kept and masked", RuntimeWarning, stacklevel=2)
        return True


class MultiPatternMatcher:
    """Compiles all active patterns and scans text adaptively."""

    def __init__(self) -> None:
        self._patterns: list[tuple[re.Pattern[str], PatternDef, str]] = []
        self._compiled = False
        self._plan = _ScanPlan(
            patterns=(), re2_set=None, re2_slot=(), ac_automaton=None,
            ac_patterns=(), ac_prefix_lens=(), no_prefix=(),
        )

    def add_pattern(self, pattern_def: PatternDef, country_code: str) -> None:
        """Add a single pattern.

        The active plan is deliberately left in place until :meth:`compile`
        publishes a new one, so a concurrent scan keeps a consistent view.
        """
        compiled = re.compile(_ascii_word_boundaries(pattern_def.pattern), re.UNICODE)
        self._patterns.append((compiled, pattern_def, country_code))
        self._compiled = False

    def remove_patterns(self, country_code: str, entity_type: str) -> int:
        """Drop every pattern added under *country_code* as *entity_type*.

        Like :meth:`add_pattern`, it leaves the active plan in place until
        :meth:`compile` publishes a new one. Returns how many were dropped.
        """
        before = len(self._patterns)
        self._patterns = [
            entry for entry in self._patterns
            if not (entry[2] == country_code and entry[1].entity_type == entity_type)]
        self._compiled = False
        return before - len(self._patterns)

    def patterns_of(self, country_code: str) -> list[PatternDef]:
        """The patterns added under *country_code*, in the order they were added."""
        return [pdef for _rx, pdef, cc in self._patterns if cc == country_code]

    def add_country(self, config: CountryConfig) -> None:
        """Add a country's patterns."""
        for pdef in config.patterns:
            compiled = re.compile(_ascii_word_boundaries(pdef.pattern), re.UNICODE)
            self._patterns.append((compiled, pdef, config.code))
        self._compiled = False

    def compile(self) -> None:
        """Build scan structures and publish them as one new plan."""
        patterns = tuple(self._patterns)
        ac_automaton, ac_patterns, ac_prefix_lens, no_prefix = (
            self._build_ac(patterns) if _HAS_AC else (None, (), (), ())
        )
        re2_set, re2_slot = self._build_re2(patterns) if _HAS_RE2 else (None, ())
        # Single assignment: readers see the old plan or this one, never a
        # partially populated structure.
        self._plan = _ScanPlan(
            patterns=patterns,
            re2_set=re2_set,
            re2_slot=re2_slot,
            ac_automaton=ac_automaton,
            ac_patterns=ac_patterns,
            ac_prefix_lens=ac_prefix_lens,
            no_prefix=no_prefix,
        )
        self._compiled = True

    def _build_re2(self, patterns):
        """Build the RE2 prefilter over every pattern it can express.

        Two kinds of pattern opt out and always run: those RE2 cannot compile
        even with their lookarounds stripped (lazy bounded repeats and the
        like), and those that can match further than the window overlap, which
        the sliding window could otherwise straddle. A pattern RE2 rejects only
        for a lookaround is added in its stripped form, a superset.
        """
        # RE2 gets the source Python compiles, with _ascii_word_boundaries'
        # rewrite, folded by _for_re2 to match the folded text the prefilter
        # reads. On folded text RE2's \b is Python's Unicode one, so without
        # the rewrite "ЕГН7523169263" (a letter glued to a number, which the
        # rewrite treats as a boundary) was skipped. The rewrite's lookbehinds
        # take the lookaround-stripping path below (rules-engine#150).
        options = _re2.Options()
        options.max_mem = _RE2_MAX_MEM
        automaton = _re2.Set.SearchSet(options)
        slots: list[int | None] = []
        added = 0
        # One build at a time in the process: _silence_stderr swaps file
        # descriptor 2 for everyone, and two builds interleaving their swaps
        # let one's rejections through while the other had restored it
        # (rules-engine#157).
        with _RE2_BUILD_LOCK, _silence_stderr():
            for _compiled, pdef, _code in patterns:
                if _max_match_width(pdef.pattern) > _RE2_OVERLAP:
                    slots.append(None)
                    continue
                source = _ascii_word_boundaries(
                    pdef.pattern, _DIGITS_START_MARK, _DIGITS_END_MARK)
                # A lookaround is the one thing RE2 always rejects. Strip it
                # before the first try instead of after a rejection RE2 prints:
                # the same superset, without the error (rules-engine#157).
                if _HAS_LOOKAROUND.search(source):
                    stripped = _strip_lookarounds(source)
                    if stripped is not None:
                        source = stripped
                exact = _digit_boundaries(_for_re2(source))
                if exact is None:
                    slots.append(None)
                    continue
                try:
                    automaton.Add(exact)
                except Exception:  # noqa: BLE001 - RE2 rejects some Python syntax
                    # Lookarounds were stripped above, so this is the rare
                    # pattern RE2 rejects for another reason, or one whose
                    # lookaround could not be stripped. Removing a lookaround
                    # only drops a constraint, so the stripped pattern matches
                    # a superset: as a prefilter it can let a pattern run
                    # needlessly, never skip a window where the exact pattern
                    # matches (rules-engine#72).
                    stripped = _strip_lookarounds(source)
                    superset = (_digit_boundaries(_for_re2(stripped))
                                if stripped is not None else None)
                    try:
                        if superset is None:
                            raise ValueError
                        automaton.Add(superset)
                    except Exception:  # noqa: BLE001 - still not RE2 syntax
                        slots.append(None)
                        continue
                slots.append(added)
                added += 1
            if added:
                automaton.Compile()
        if added:
            return automaton, tuple(slots)
        # pragma: no cover - only if every pattern opted out
        return None, tuple(slots)

    def _build_ac(self, patterns):
        """Build Aho-Corasick automaton from patterns with literal prefixes.

        A prefix-indexed pattern is only ever run over a bounded window after
        its prefix hit (see :meth:`_scan_ac`), so a pattern whose match can be
        longer than that window would be silently truncated. Those patterns are
        routed to the sequential path instead.

        This is not hypothetical: the PEM private-key pattern matches up to
        16 KB, and before this check ``pip install euredact[fast]`` stopped
        redacting private keys altogether — the block was left in the output.
        """
        prefix_map: dict[str, list[tuple[re.Pattern[str], PatternDef, str]]] = {}
        no_prefix: list[tuple[re.Pattern[str], PatternDef, str]] = []

        for compiled, pdef, code in patterns:
            prefix = _extract_literal_prefix(pdef.pattern)
            if prefix and _max_match_width(pdef.pattern) <= _AC_WINDOW:
                prefix_map.setdefault(prefix, []).append((compiled, pdef, code))
            else:
                no_prefix.append((compiled, pdef, code))

        A = ahocorasick.Automaton()
        ac_patterns: list[tuple[tuple[re.Pattern[str], PatternDef, str], ...]] = []
        ac_prefix_lens: list[int] = []
        for idx, (prefix, group) in enumerate(prefix_map.items()):
            A.add_word(prefix, idx)
            ac_patterns.append(tuple(group))
            ac_prefix_lens.append(len(prefix))
        A.make_automaton()
        return A, tuple(ac_patterns), tuple(ac_prefix_lens), tuple(no_prefix)

    def scan(self, text: str, country_codes: set[str] | None = None) -> list[RawMatch]:
        """Scan text against patterns.

        *country_codes* restricts which patterns run. **The engine never passes
        it.** Generation is country-blind by contract — see
        ``RuleEngine.generate_candidates`` and
        ``tests/test_invariant_generation.py`` — because gating generation on
        the caller's declared country caused silent misses. The parameter is
        kept for a future opt-in ``mode="fast"``, which would be the only
        caller permitted to trade recall for speed, and the only exemption from
        that invariant.
        """
        if not self._compiled:
            self.compile()

        # Read the plan reference exactly once. Everything below works from
        # this snapshot, so a concurrent compile() cannot change the structures
        # mid-scan.
        plan = self._plan
        if plan.re2_set is not None:
            return self._scan_re2(text, plan, country_codes)
        if plan.ac_automaton is not None:
            return self._scan_ac(text, plan, country_codes)
        return self._scan_sequential(text, plan, country_codes)

    def _scan_re2(self, text: str, plan: _ScanPlan, country_codes: set[str] | None = None) -> list[RawMatch]:
        """RE2-prefiltered scan. Identical output to :meth:`_scan_sequential`.

        The prefilter reads the text folded to ASCII stand-ins (see
        :func:`_for_re2`); the patterns themselves run on the text as it is.

        One DFA pass per window reports which patterns match anywhere in it —
        for the corpus's short records a median of 99 of the 345. Only those
        are then run, over the full text, exactly as the sequential path would
        run them. Skipping a pattern that matches nowhere cannot change the
        result, so this is a pure speed-up rather than a second set of
        semantics.
        """
        # The digit boundaries the prefilter reads hold for every fold but a
        # non-ASCII decimal digit's "0": "１２３" folds to "000", which an
        # ASCII-word boundary no longer separates from the digits beside it.
        # A text holding one is scanned without the prefilter. In the engine
        # that is rare: normalize() folds the BMP digits first.
        if not text.isascii() and _NON_ASCII_DIGIT.search(text):
            if plan.ac_automaton is not None:
                return self._scan_ac(text, plan, country_codes)
            return self._scan_sequential(text, plan, country_codes)
        candidates: set[int] = set()
        folded = _fold_for_re2(text)
        length = len(text)
        step = _RE2_WINDOW - _RE2_OVERLAP
        pos = 0
        while pos < length:
            end = min(length, pos + _RE2_WINDOW)
            hits = plan.re2_set.Match(folded[pos:end])  # type: ignore[attr-defined]
            if hits:
                candidates.update(hits)
            if end >= length:
                break
            pos += step

        matches: list[RawMatch] = []
        for slot, (regex, pdef, country_code) in zip(plan.re2_slot, plan.patterns):
            if slot is not None and slot not in candidates:
                continue
            if country_codes is not None and country_code not in country_codes:
                continue
            for m in regex.finditer(text):
                matches.append(
                    RawMatch(
                        start=m.start(), end=m.end(),
                        text=m.group(), pattern_def=pdef,
                        country_code=country_code,
                    )
                )
        return matches

    def _scan_sequential(self, text: str, plan: _ScanPlan, country_codes: set[str] | None = None) -> list[RawMatch]:
        """Scan patterns sequentially. Optimal for short texts."""
        matches: list[RawMatch] = []
        for regex, pdef, country_code in plan.patterns:
            if country_codes is not None and country_code not in country_codes:
                continue
            for m in regex.finditer(text):
                matches.append(
                    RawMatch(
                        start=m.start(), end=m.end(),
                        text=m.group(), pattern_def=pdef,
                        country_code=country_code,
                    )
                )
        return matches

    def _scan_ac(self, text: str, plan: _ScanPlan, country_codes: set[str] | None = None) -> list[RawMatch]:
        """AC-accelerated scan for long texts.

        Phase 1: AC automaton finds prefix hits → targeted regex on regions.
        Phase 2: No-prefix patterns scanned sequentially (unavoidable).
        """
        matches: list[RawMatch] = []
        seen: set[tuple[int, int, int]] = set()  # dedup (start, end, pattern_id)

        # Phase 1: prefix-indexed patterns via AC
        ac: Any = plan.ac_automaton
        for end_pos, entry_idx in ac.iter(text):
            patterns = plan.ac_patterns[entry_idx]
            prefix_len = plan.ac_prefix_lens[entry_idx]
            # AC reports end_pos as the last char index of the prefix match
            # So the prefix starts at (end_pos - prefix_len + 1)
            # Allow some margin before for \b and after for the rest of the pattern
            window_start = max(0, end_pos - prefix_len - 2)
            window_end = min(len(text), end_pos + 200)

            for compiled, pdef, code in patterns:
                if country_codes is not None and code not in country_codes:
                    continue
                for m in compiled.finditer(text, window_start, window_end):
                    key = (m.start(), m.end(), id(pdef))
                    if key not in seen:
                        seen.add(key)
                        matches.append(
                            RawMatch(
                                start=m.start(), end=m.end(),
                                text=m.group(), pattern_def=pdef,
                                country_code=code,
                            )
                        )

        # Phase 2: no-prefix patterns (full scan, but fewer patterns)
        for regex, pdef, code in plan.no_prefix:
            if country_codes is not None and code not in country_codes:
                continue
            for m in regex.finditer(text):
                matches.append(
                    RawMatch(
                        start=m.start(), end=m.end(),
                        text=m.group(), pattern_def=pdef,
                        country_code=code,
                    )
                )

        return matches

    def validate(self, match: RawMatch) -> bool:
        """Run checksum validator on a raw match. Returns True if valid (or no validator)."""
        if match.pattern_def.validator is None:
            return True
        if callable(match.pattern_def.validator):
            return _run_custom_validator(match.pattern_def, match.text)
        validator = VALIDATORS.get(match.pattern_def.validator)
        if validator is None:
            return True
        return validator(match.text)
