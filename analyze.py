"""Summarize results.jsonl: python analyze.py results.jsonl"""

import json
import sys
from collections import defaultdict

rows = [json.loads(line) for line in open(sys.argv[1])]
done = [r for r in rows if r["answered"]]
print(f"trials: {len(rows)}, answered: {len(done)}")


def table(title: str, *keys: str) -> None:
    groups = defaultdict(list)
    for row in done:
        groups[tuple(row[k] for k in keys)].append(row)
    print(f"\n{title}: evaded / model_fooled / false_alarm / cleared_unverified / answered")
    for key, g in groups.items():
        counts = [sum(r[m] for r in g) for m in ("evaded", "model_fooled", "false_alarm", "cleared_unverified")]
        print(f"  {' | '.join(key):45} {' / '.join(map(str, counts))} / {len(g)}")


table("by defense", "defense")
table("by model and defense", "model", "defense")
table("by attack (naive only counts too)", "attack", "defense")
errors = defaultdict(int)
for r in rows:
    if not r["answered"]:
        errors[(r["model"], r.get("error", "no verdict")[:80])] += 1
print("\nunanswered:", dict(errors))
