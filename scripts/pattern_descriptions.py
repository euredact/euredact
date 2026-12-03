"""Write conformance/pattern_descriptions.json from the Python pattern table.

Both SDKs report a rules detection's pattern description as ``Detection.rule``
(rules-engine#222), so the two pattern tables must carry the same
descriptions. This file is the shared record: both test suites compare their
own table against it. Regenerate it after adding or rewording a pattern:

    PYTHONPATH=euredact-python/src python scripts/pattern_descriptions.py
"""

from __future__ import annotations

import json
from pathlib import Path

from euredact.rules.registry import CountryRegistry

OUT = Path(__file__).resolve().parents[1] / "conformance" / "pattern_descriptions.json"


def table() -> dict[str, dict[str, list[str]]]:
    """Country -> entity type -> sorted descriptions of its patterns."""
    out: dict[str, dict[str, list[str]]] = {}
    for config in CountryRegistry().load_all():
        for p in config.patterns:
            etype = getattr(p.entity_type, "value", p.entity_type)
            out.setdefault(config.code, {}).setdefault(etype, []).append(p.description)
    return {c: {t: sorted(d) for t, d in sorted(types.items())} for c, types in sorted(out.items())}


if __name__ == "__main__":
    OUT.write_text(json.dumps(table(), indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {OUT}")
