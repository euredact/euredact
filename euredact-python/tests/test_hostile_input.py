"""redact() stays linear in the text, whatever the text (rules-engine#307).

Three patterns once grew much faster than the text: a run of mask characters
("*" * 150 took 13 s), the Polish case reference on "AA-AA-..." (36 s for
80,000 characters) and the assigned SECRET value on a word of "::". Text
reaches redact() from people the caller does not know, often on a server, so
this sweeps the shapes that bring such patterns out -- one short unit
repeated, then an ending that makes the match fail -- and holds the fastest
growing of them to linear growth: eight times the text may take about eight
times as long, never the square.

A hanging pattern holds the GIL, so the sweep runs in a process of its own and
its timeout fails the test instead of stalling the suite. Mirrored by
euredact-ts/src/__tests__/hostileInput.ts. Synthetic values only.
"""

import json
import subprocess
import sys
from pathlib import Path

SWEEP = """
import itertools, json, time
from euredact import clear, redact

# Every unit of one or two characters, and three-character units over the
# characters patterns repeat on.
units = ["".join(t) for k in (1, 2) for t in itertools.product("Aa1.-*•xX :/@é", repeat=k)]
units += ["".join(t) for t in itertools.product("A1.-*x ", repeat=3)]
tails = ["", "1234", "!"]

def took(text, tries=1):
    best = float("inf")
    for _ in range(tries):
        clear()                         # a cached result would time nothing
        started = time.perf_counter()
        redact(text, countries=["NL"])
        best = min(best, time.perf_counter() - started)
    return best

def fill(unit, n, tail):
    return unit * (n // len(unit)) + tail

took("warm up 1234")
# Every shape at two lengths, ranked by how much four times the text costs:
# the slowest shapes are mostly heavy and linear, and would hide a square.
shapes = sorted(((took(fill(u, 3000, t)) / max(took(fill(u, 750, t)), 0.0005), u, t)
                 for u in units for t in tails), reverse=True)[:8]
rows = []
for _, unit, tail in shapes:
    rows.append([unit, tail, took(fill(unit, 1500, tail), tries=3),
                 took(fill(unit, 12000, tail), tries=2)])
print(json.dumps(rows))
"""

#: Eight times the text. Linear is about 8 on any box; the patterns this was
#: written for were above 28, and a square would be 64.
MAX_GROWTH = 16


def test_no_text_shape_grows_faster_than_linear():
    src = Path(__file__).resolve().parent.parent / "src"
    done = subprocess.run([sys.executable, "-c", SWEEP], capture_output=True, text=True,
                          timeout=180, check=True, cwd=src)
    for unit, tail, small, big in json.loads(done.stdout):
        growth = big / max(small, 0.002)
        assert growth < MAX_GROWTH, (
            f"{unit!r} * n + {tail!r}: {small:.3f} s at 1,500 characters, "
            f"{big:.3f} s at 12,000 ({growth:.0f}x)")
