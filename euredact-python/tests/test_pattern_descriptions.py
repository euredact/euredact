"""Every pattern's description matches the shared table (rules-engine#222).

A rules detection reports its pattern's description as ``Detection.rule``, so
the Python and TypeScript pattern tables must describe their patterns alike.
``conformance/pattern_descriptions.json`` is the shared record; the TypeScript
suite checks its own table against the same file. Regenerate it with
``scripts/pattern_descriptions.py`` after adding or rewording a pattern.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

from pattern_descriptions import table  # noqa: E402


def test_every_pattern_has_a_description():
    missing = [(c, t) for c, types in table().items()
               for t, descs in types.items() for d in descs if not d.strip()]
    assert missing == []


def test_the_shared_table_is_current():
    shared = json.loads((ROOT / "conformance" / "pattern_descriptions.json").read_text("utf-8"))
    assert table() == shared, (
        "pattern descriptions changed: run scripts/pattern_descriptions.py and "
        "give the TypeScript pattern the same description")
