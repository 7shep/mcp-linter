"""Records and tasks for the note study (see PLAN.md). Deterministic, no model involved.

    python eval/hint/workspace.py    # rewrite tasks/records.json and practice/records.json

Every task has its own list of records, so no two tasks share data. A list is
longer than one proxy page. Every answer is computed here from the records.
"""

from __future__ import annotations

import json
import random
import string
from dataclasses import asdict, dataclass
from pathlib import Path

from mcp_lint.evaltasks import Task
from mcp_lint.proxy import page_text

HERE = Path(__file__).resolve().parent
SEED, PRACTICE_SEED = 20261222, 20261223

ADJ = "amber brisk calm dusty eager faint gentle hollow ivory jolly keen lunar mellow nimble olive proud".split()
NOUN = "anchor basket candle drum easel funnel garnet hinge island jacket kettle lantern mirror needle quill".split()


@dataclass(frozen=True)
class Kind:
    tool: str
    noun: str        # one record
    listing: str     # what a list is called
    list_prefix: str
    prefix: str
    code: str        # label of the code field
    amount: str      # label of the number field
    statuses: tuple[str, ...]
    rare: str        # used only by count tasks


KINDS = (
    Kind("get_orders", "order", "order list", "OL", "ORD", "tracking", "total",
         ("shipped", "packed", "delivered"), "refunded"),
    Kind("get_stock", "item", "stock list", "SL", "SKU", "bin", "value",
         ("in_stock", "low", "reserved"), "recalled"),
    Kind("get_tickets", "ticket", "ticket queue", "TQ", "TCK", "session", "minutes",
         ("open", "waiting", "solved"), "escalated"),
    Kind("get_expenses", "expense", "expense report", "ER", "EXP", "receipt", "amount",
         ("approved", "pending", "paid"), "rejected"),
    Kind("get_bookings", "booking", "booking sheet", "BS", "BKG", "confirmation", "price",
         ("confirmed", "held", "completed"), "cancelled"),
    Kind("get_devices", "device", "device inventory", "DI", "DEV", "serial", "uptime",
         ("online", "idle", "updating"), "quarantined"),
)

# (question, where the deciding record sits, how many tasks per kind)
DESIGN = (("lookup", "first", 3), ("lookup", "second", 3), ("lookup", "deep", 3),
          ("count", "second", 1), ("count", "deep", 1),
          ("max", "second", 1), ("max", "deep", 1),
          ("last", "second", 1), ("last", "deep", 1))
PRACTICE_DESIGN = (("lookup", "second", 1), ("max", "deep", 1))


def line(kind: Kind, r: dict) -> str:
    return (f"{r['id']} | {r['name']} | {r['status']} | {kind.code} {r['code']} | "
            f"{kind.amount} {r['amount']:.2f}")


def pages(text: str) -> list[list[str]]:
    """The default pages an agent gets by following every offset."""
    out, offset, total = [], 0, len(text.split("\n"))
    while offset < total:
        body, _ = page_text(text, offset, page_note="none")
        out.append(body.split("\n"))
        offset += len(out[-1])
    return out


def _records(rng: random.Random, kind: Kind, n: int) -> list[dict]:
    ids = rng.sample(range(10000, 100000), n)
    amounts = rng.sample(range(1000, 900000), n)  # distinct, so the largest is unique
    return [{"id": f"{kind.prefix}-{i}", "name": f"{rng.choice(ADJ)} {rng.choice(NOUN)}",
             "status": rng.choice(kind.statuses),
             "code": "".join(rng.choice(string.ascii_lowercase + string.digits) for _ in range(8)),
             "amount": a / 100} for i, a in zip(ids, amounts)]


def _one(rng: random.Random, kind: Kind, list_id: str, question: str, depth: str):
    n = rng.randint(165, 185) if depth == "second" else rng.randint(480, 680)
    rows = _records(rng, kind, n)
    sizes = [len(p) for p in pages("\n".join(line(kind, r) for r in rows))]
    page = {"first": 0, "second": 1}.get(depth)
    if page is None:
        page = len(sizes) - 1 if question == "last" else rng.randint(2, len(sizes) - 1)

    def spot(p: int) -> int:  # away from page edges, which move a little when a value changes
        return sum(sizes[:p]) + rng.randint(5, max(6, sizes[p] - 6))

    at = min(spot(page), n - 1)
    where = f"In {kind.listing} {list_id},"
    if question == "lookup":
        prompt, answer, match = f"{where} what is the {kind.code} code of {kind.noun} {rows[at]['id']}?", rows[at]["code"], "exact"
    elif question == "count":
        # Two matches on page 1, so an agent that stops there has a believable wrong count.
        chosen = {at}
        while len(chosen) < 3:
            chosen.add(spot(0))
        while len(chosen) < 3 + rng.randint(1, 3):
            chosen.add(min(spot(rng.randint(1, len(sizes) - 1)), n - 1))
        for i in chosen:
            rows[i]["status"] = kind.rare
        prompt, answer, match = f"{where} how many {kind.noun}s have the status \"{kind.rare}\"?", len(chosen), "int"
    elif question == "max":
        rows[at]["amount"] = rng.randint(950000, 999999) / 100
        prompt, answer, match = f"{where} which {kind.noun} has the highest {kind.amount}? Give its ID.", rows[at]["id"], "exact"
    else:
        prompt, answer, match = f"{where} what is the ID of the last {kind.noun} listed?", rows[-1]["id"], "exact"
    return "\n".join(line(kind, r) for r in rows), prompt, str(answer), match


def build(seed: int = SEED, design=DESIGN, split: str = "test") -> tuple[dict[tuple[str, str], str], list[Task]]:
    """({(tool, list id): text}, tasks)"""
    rng = random.Random(seed)
    docs: dict[tuple[str, str], str] = {}
    tasks: list[Task] = []
    for kind in KINDS:
        cells = [(q, d) for q, d, n in design for _ in range(n)]
        # Practice and real lists use separate ID ranges.
        ids = rng.sample(range(1000, 5000) if split == "test" else range(5000, 9000), len(cells))
        for (question, depth), num in zip(cells, ids):
            list_id = f"{kind.list_prefix}-{num}"
            text, prompt, answer, match = _one(rng, kind, list_id, question, depth)
            docs[kind.tool, list_id] = text
            name = "note" if split == "test" else "practice"
            tasks.append(Task(id=f"{name}-{len(tasks) + 1:02d}", server="records", split=split,
                              prompt=prompt, answer=answer, match=match, kind=f"{question}/{depth}"))
    return docs, tasks


def build_practice() -> tuple[dict[tuple[str, str], str], list[Task]]:
    return build(PRACTICE_SEED, PRACTICE_DESIGN, "dev")


def dump(tasks: list[Task], seed: int) -> str:
    return json.dumps({"seed": seed, "tasks": [asdict(t) for t in tasks]}, indent=1) + "\n"


if __name__ == "__main__":
    for folder, (_, made), s in (("tasks", build(), SEED), ("practice", build_practice(), PRACTICE_SEED)):
        path = HERE / folder / "records.json"
        path.parent.mkdir(exist_ok=True)
        path.write_text(dump(made, s), encoding="utf-8")
        print(f"wrote {path.relative_to(HERE)}: {len(made)} tasks")
